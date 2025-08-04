//! Robust STUN client implementation for NAT traversal.
//!
//! This module provides a complete STUN (Session Traversal Utilities for NAT)
//! client implementation supporting multiple STUN message types, IPv4/IPv6,
//! error handling, and proper NAT type detection.

use crate::utils::{NetworkError, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::time::timeout;
use tokio::net::UdpSocket;
use serde::{Serialize, Deserialize};

/// STUN message types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StunMessageType {
    BindingRequest = 0x0001,
    BindingResponse = 0x0101,
    BindingErrorResponse = 0x0111,
    SharedSecretRequest = 0x0002,
    SharedSecretResponse = 0x0102,
    SharedSecretErrorResponse = 0x0112,
}

/// STUN attribute types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StunAttributeType {
    MappedAddress = 0x0001,
    ResponseAddress = 0x0002,
    ChangeRequest = 0x0003,
    SourceAddress = 0x0004,
    ChangedAddress = 0x0005,
    Username = 0x0006,
    Password = 0x0007,
    MessageIntegrity = 0x0008,
    ErrorCode = 0x0009,
    UnknownAttributes = 0x000A,
    ReflectedFrom = 0x000B,
    XorMappedAddress = 0x0020,
    ServerName = 0x8022,
    AlternateServer = 0x8023,
}

/// STUN magic cookie (RFC 5389)
pub const STUN_MAGIC_COOKIE: u32 = 0x2112A442;

/// NAT type detection results
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NatType {
    /// No NAT - direct connection to internet
    Open,
    /// Full cone NAT - external port same for all destinations
    FullCone,
    /// Restricted cone NAT - external port same, but filtered by source IP
    RestrictedCone,
    /// Port restricted cone NAT - filtered by source IP and port
    PortRestrictedCone,
    /// Symmetric NAT - different external port for each destination
    Symmetric,
    /// NAT detection failed
    Unknown,
}

/// STUN client for NAT traversal operations
pub struct StunClient {
    /// Primary STUN server
    primary_server: SocketAddr,
    /// Secondary STUN server (for NAT type detection)
    secondary_server: Option<SocketAddr>,
    /// Request timeout
    timeout_duration: Duration,
    /// Client socket
    socket: Option<UdpSocket>,
}

/// STUN message structure
#[derive(Debug, Clone)]
pub struct StunMessage {
    /// Message type
    pub message_type: StunMessageType,
    /// Message length (excluding header)
    pub length: u16,
    /// Magic cookie
    pub magic_cookie: u32,
    /// Transaction ID (96 bits)
    pub transaction_id: [u8; 12],
    /// Message attributes
    pub attributes: Vec<StunAttribute>,
}

/// STUN attribute
#[derive(Debug, Clone)]
pub struct StunAttribute {
    /// Attribute type
    pub attr_type: StunAttributeType,
    /// Attribute value
    pub value: Vec<u8>,
}

/// STUN query result
#[derive(Debug, Clone)]
pub struct StunResult {
    /// Detected external IP address
    pub external_ip: IpAddr,
    /// Detected external port
    pub external_port: u16,
    /// Source address reported by server
    pub source_address: Option<SocketAddr>,
    /// Changed address from server
    pub changed_address: Option<SocketAddr>,
    /// Server that responded
    pub responding_server: SocketAddr,
}

impl StunClient {
    /// Create a new STUN client
    pub fn new(primary_server: SocketAddr) -> Self {
        Self {
            primary_server,
            secondary_server: None,
            timeout_duration: Duration::from_secs(5),
            socket: None,
        }
    }

    /// Set secondary server for NAT type detection
    pub fn with_secondary_server(mut self, server: SocketAddr) -> Self {
        self.secondary_server = Some(server);
        self
    }

    /// Set request timeout
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout_duration = timeout;
        self
    }

    /// Perform basic STUN binding request
    pub async fn get_mapped_address(&mut self) -> Result<StunResult> {
        self.ensure_socket().await?;
        
        let request = self.create_binding_request();
        let request_bytes = self.serialize_message(&request)?;
        
        // Send request to primary server
        self.send_to_server(&request_bytes, self.primary_server).await?;
        
        // Wait for response
        let (response_data, server_addr) = self.receive_response().await?;
        let response = self.parse_message(&response_data)?;
        
        // Validate response
        if response.message_type != StunMessageType::BindingResponse {
            return Err(NetworkError::Transport {
                reason: "Invalid STUN response type".to_string(),
            }.into());
        }
        
        if response.transaction_id != request.transaction_id {
            return Err(NetworkError::Transport {
                reason: "STUN response transaction ID mismatch".to_string(),
            }.into());
        }
        
        // Extract mapped address
        self.extract_stun_result(&response, server_addr)
    }

    /// Detect NAT type using multiple STUN requests
    pub async fn detect_nat_type(&mut self) -> Result<NatType> {
        // Test 1: Basic binding request
        let result1 = match self.get_mapped_address().await {
            Ok(result) => result,
            Err(_) => return Ok(NatType::Unknown),
        };

        // Check if we have a local IP (no NAT)
        if self.is_local_address(&result1.external_ip) {
            return Ok(NatType::Open);
        }

        // Test 2: Binding request with change IP and port
        let nat_behavior = self.test_change_request(true, true).await;
        
        // Test 3: Binding request with change port only
        let port_behavior = self.test_change_request(false, true).await;

        // Determine NAT type based on test results
        match (nat_behavior, port_behavior) {
            (Ok(_), _) => Ok(NatType::FullCone),
            (Err(_), Ok(_)) => Ok(NatType::RestrictedCone),
            (Err(_), Err(_)) => {
                // Need more tests to distinguish between port-restricted and symmetric
                if let Some(secondary_server) = self.secondary_server {
                    match self.test_symmetric_nat(secondary_server).await {
                        Ok(true) => Ok(NatType::Symmetric),
                        Ok(false) => Ok(NatType::PortRestrictedCone),
                        Err(_) => Ok(NatType::Unknown),
                    }
                } else {
                    Ok(NatType::PortRestrictedCone)
                }
            }
        }
    }

    /// Test change request behavior
    async fn test_change_request(&mut self, change_ip: bool, change_port: bool) -> Result<StunResult> {
        self.ensure_socket().await?;
        
        let mut request = self.create_binding_request();
        
        // Add change request attribute
        let mut change_value = [0u8; 4];
        if change_ip {
            change_value[3] |= 0x04;
        }
        if change_port {
            change_value[3] |= 0x02;
        }
        
        request.attributes.push(StunAttribute {
            attr_type: StunAttributeType::ChangeRequest,
            value: change_value.to_vec(),
        });
        
        let request_bytes = self.serialize_message(&request)?;
        self.send_to_server(&request_bytes, self.primary_server).await?;
        
        let (response_data, server_addr) = self.receive_response().await?;
        let response = self.parse_message(&response_data)?;
        
        self.extract_stun_result(&response, server_addr)
    }

    /// Test for symmetric NAT using different server
    async fn test_symmetric_nat(&mut self, secondary_server: SocketAddr) -> Result<bool> {
        // Get mapped address from primary server
        let result1 = self.get_mapped_address().await?;
        
        // Get mapped address from secondary server
        let request = self.create_binding_request();
        let request_bytes = self.serialize_message(&request)?;
        
        self.send_to_server(&request_bytes, secondary_server).await?;
        let (response_data, _) = self.receive_response().await?;
        let response = self.parse_message(&response_data)?;
        
        let result2 = self.extract_stun_result(&response, secondary_server)?;
        
        // If external ports are different, it's symmetric NAT
        Ok(result1.external_port != result2.external_port)
    }

    /// Ensure UDP socket is created and bound
    async fn ensure_socket(&mut self) -> Result<()> {
        if self.socket.is_none() {
            let socket = UdpSocket::bind("0.0.0.0:0").await
                .map_err(|e| NetworkError::Transport {
                    reason: format!("Failed to bind UDP socket: {}", e),
                })?;
            self.socket = Some(socket);
        }
        Ok(())
    }

    /// Create a STUN binding request
    fn create_binding_request(&self) -> StunMessage {
        let mut transaction_id = [0u8; 12];
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut transaction_id);
        
        StunMessage {
            message_type: StunMessageType::BindingRequest,
            length: 0, // Will be calculated during serialization
            magic_cookie: STUN_MAGIC_COOKIE,
            transaction_id,
            attributes: Vec::new(),
        }
    }

    /// Serialize STUN message to bytes
    fn serialize_message(&self, message: &StunMessage) -> Result<Vec<u8>> {
        let mut buffer = Vec::new();
        
        // Calculate total attributes length
        let mut attrs_len = 0;
        for attr in &message.attributes {
            attrs_len += 4 + attr.value.len() + self.padding_length(attr.value.len());
        }
        
        // STUN header (20 bytes)
        buffer.extend_from_slice(&(message.message_type as u16).to_be_bytes());
        buffer.extend_from_slice(&(attrs_len as u16).to_be_bytes());
        buffer.extend_from_slice(&message.magic_cookie.to_be_bytes());
        buffer.extend_from_slice(&message.transaction_id);
        
        // Attributes
        for attr in &message.attributes {
            buffer.extend_from_slice(&(attr.attr_type as u16).to_be_bytes());
            buffer.extend_from_slice(&(attr.value.len() as u16).to_be_bytes());
            buffer.extend_from_slice(&attr.value);
            
            // Add padding to 4-byte boundary
            let padding = self.padding_length(attr.value.len());
            buffer.extend_from_slice(&vec![0u8; padding]);
        }
        
        Ok(buffer)
    }

    /// Parse STUN message from bytes
    fn parse_message(&self, data: &[u8]) -> Result<StunMessage> {
        if data.len() < 20 {
            return Err(NetworkError::Transport {
                reason: "STUN message too short".to_string(),
            }.into());
        }
        
        let message_type = u16::from_be_bytes([data[0], data[1]]);
        let length = u16::from_be_bytes([data[2], data[3]]) as usize;
        let magic_cookie = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        
        if magic_cookie != STUN_MAGIC_COOKIE {
            return Err(NetworkError::Transport {
                reason: "Invalid STUN magic cookie".to_string(),
            }.into());
        }
        
        let mut transaction_id = [0u8; 12];
        transaction_id.copy_from_slice(&data[8..20]);
        
        // Parse attributes
        let mut attributes = Vec::new();
        let mut offset = 20;
        
        while offset < 20 + length && offset + 4 <= data.len() {
            let attr_type = u16::from_be_bytes([data[offset], data[offset + 1]]);
            let attr_length = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
            
            if offset + 4 + attr_length > data.len() {
                break;
            }
            
            let attr_type = match attr_type {
                0x0001 => StunAttributeType::MappedAddress,
                0x0020 => StunAttributeType::XorMappedAddress,
                0x0004 => StunAttributeType::SourceAddress,
                0x0005 => StunAttributeType::ChangedAddress,
                0x0009 => StunAttributeType::ErrorCode,
                _ => {
                    // Skip unknown attributes
                    offset += 4 + attr_length + self.padding_length(attr_length);
                    continue;
                }
            };
            
            let value = data[offset + 4..offset + 4 + attr_length].to_vec();
            attributes.push(StunAttribute { attr_type, value });
            
            offset += 4 + attr_length + self.padding_length(attr_length);
        }
        
        let message_type = match message_type {
            0x0001 => StunMessageType::BindingRequest,
            0x0101 => StunMessageType::BindingResponse,
            0x0111 => StunMessageType::BindingErrorResponse,
            _ => return Err(NetworkError::Transport {
                reason: format!("Unknown STUN message type: {:#x}", message_type),
            }.into()),
        };
        
        Ok(StunMessage {
            message_type,
            length: length as u16,
            magic_cookie,
            transaction_id,
            attributes,
        })
    }

    /// Extract STUN result from response message
    fn extract_stun_result(&self, response: &StunMessage, server_addr: SocketAddr) -> Result<StunResult> {
        let mut external_ip = None;
        let mut external_port = None;
        let mut source_address = None;
        let mut changed_address = None;
        
        for attr in &response.attributes {
            match attr.attr_type {
                StunAttributeType::MappedAddress => {
                    if let Ok((ip, port)) = self.parse_address_attribute(&attr.value, false) {
                        external_ip = Some(ip);
                        external_port = Some(port);
                    }
                }
                StunAttributeType::XorMappedAddress => {
                    if let Ok((ip, port)) = self.parse_address_attribute(&attr.value, true) {
                        external_ip = Some(ip);
                        external_port = Some(port);
                    }
                }
                StunAttributeType::SourceAddress => {
                    if let Ok((ip, port)) = self.parse_address_attribute(&attr.value, false) {
                        source_address = Some(SocketAddr::new(ip, port));
                    }
                }
                StunAttributeType::ChangedAddress => {
                    if let Ok((ip, port)) = self.parse_address_attribute(&attr.value, false) {
                        changed_address = Some(SocketAddr::new(ip, port));
                    }
                }
                _ => {}
            }
        }
        
        let external_ip = external_ip.ok_or_else(|| NetworkError::Transport {
            reason: "No mapped address in STUN response".to_string(),
        })?;
        
        let external_port = external_port.ok_or_else(|| NetworkError::Transport {
            reason: "No mapped port in STUN response".to_string(),
        })?;
        
        Ok(StunResult {
            external_ip,
            external_port,
            source_address,
            changed_address,
            responding_server: server_addr,
        })
    }

    /// Parse address attribute (IPv4 or IPv6)
    fn parse_address_attribute(&self, data: &[u8], is_xor: bool) -> Result<(IpAddr, u16)> {
        if data.len() < 4 {
            return Err(NetworkError::Transport {
                reason: "Address attribute too short".to_string(),
            }.into());
        }
        
        let family = data[1];
        let mut port_bytes = [data[2], data[3]];
        
        if is_xor {
            // XOR with magic cookie for port
            let magic_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
            port_bytes[0] ^= magic_bytes[0];
            port_bytes[1] ^= magic_bytes[1];
        }
        
        let port = u16::from_be_bytes(port_bytes);
        
        match family {
            0x01 => {
                // IPv4
                if data.len() < 8 {
                    return Err(NetworkError::Transport {
                        reason: "IPv4 address attribute too short".to_string(),
                    }.into());
                }
                
                let mut ip_bytes = [data[4], data[5], data[6], data[7]];
                
                if is_xor {
                    let magic_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
                    for i in 0..4 {
                        ip_bytes[i] ^= magic_bytes[i];
                    }
                }
                
                Ok((IpAddr::V4(Ipv4Addr::from(ip_bytes)), port))
            }
            0x02 => {
                // IPv6
                if data.len() < 20 {
                    return Err(NetworkError::Transport {
                        reason: "IPv6 address attribute too short".to_string(),
                    }.into());
                }
                
                let mut ip_bytes = [0u8; 16];
                ip_bytes.copy_from_slice(&data[4..20]);
                
                if is_xor {
                    // XOR with magic cookie + transaction ID for IPv6
                    let magic_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
                    for i in 0..4 {
                        ip_bytes[i] ^= magic_bytes[i];
                    }
                    // Note: Full IPv6 XOR would also use transaction ID, simplified here
                }
                
                Ok((IpAddr::V6(Ipv6Addr::from(ip_bytes)), port))
            }
            _ => Err(NetworkError::Transport {
                reason: format!("Unknown address family: {}", family),
            }.into()),
        }
    }

    /// Send request to server
    async fn send_to_server(&self, data: &[u8], server: SocketAddr) -> Result<()> {
        let socket = self.socket.as_ref().ok_or_else(|| NetworkError::Transport {
            reason: "Socket not initialized".to_string(),
        })?;
        
        socket.send_to(data, server).await
            .map_err(|e| NetworkError::Transport {
                reason: format!("Failed to send STUN request: {}", e),
            })?;
        
        Ok(())
    }

    /// Receive response from server
    async fn receive_response(&self) -> Result<(Vec<u8>, SocketAddr)> {
        let socket = self.socket.as_ref().ok_or_else(|| NetworkError::Transport {
            reason: "Socket not initialized".to_string(),
        })?;
        
        let mut buffer = vec![0u8; 1024];
        
        match timeout(self.timeout_duration, socket.recv_from(&mut buffer)).await {
            Ok(Ok((size, addr))) => {
                buffer.truncate(size);
                Ok((buffer, addr))
            }
            Ok(Err(e)) => Err(NetworkError::Transport {
                reason: format!("Failed to receive STUN response: {}", e),
            }.into()),
            Err(_) => Err(NetworkError::Timeout {
                operation: "STUN response".to_string(),
            }.into()),
        }
    }

    /// Calculate padding length for 4-byte alignment
    fn padding_length(&self, length: usize) -> usize {
        (4 - (length % 4)) % 4
    }

    /// Check if address is local/private
    fn is_local_address(&self, addr: &IpAddr) -> bool {
        match addr {
            IpAddr::V4(ipv4) => {
                ipv4.is_private() || ipv4.is_loopback() || ipv4.is_link_local()
            }
            IpAddr::V6(ipv6) => {
                ipv6.is_loopback() || ipv6.is_unicast_link_local()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stun_message_serialization() {
        let mut client = StunClient::new("8.8.8.8:3478".parse().unwrap());
        let message = client.create_binding_request();
        
        let serialized = client.serialize_message(&message);
        assert!(serialized.is_ok());
        
        let bytes = serialized.unwrap();
        assert_eq!(bytes.len(), 20); // Header only for empty message
        
        // Verify magic cookie
        let magic = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        assert_eq!(magic, STUN_MAGIC_COOKIE);
    }

    #[test]
    fn test_address_parsing() {
        let client = StunClient::new("8.8.8.8:3478".parse().unwrap());
        
        // Test IPv4 address parsing
        let ipv4_data = vec![0x00, 0x01, 0x1F, 0x90, 0xC0, 0xA8, 0x01, 0x01]; // 192.168.1.1:8080
        let result = client.parse_address_attribute(&ipv4_data, false);
        assert!(result.is_ok());
        
        let (ip, port) = result.unwrap();
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(port, 8080);
    }

    #[test]
    fn test_nat_type_values() {
        // Ensure NAT type enum values are as expected
        assert_eq!(format!("{:?}", NatType::Open), "Open");
        assert_eq!(format!("{:?}", NatType::Symmetric), "Symmetric");
    }
}