// Web interface JavaScript for Secure P2P Messenger

class MessengerUI {
    constructor() {
        this.selectedPeer = null;
        this.peers = [];
        this.messages = [];
        this.updateInterval = null;
        
        this.init();
    }

    async init() {
        console.log('🚀 Initializing Secure P2P Messenger UI...');
        
        // Load initial data
        await this.loadProfile();
        await this.loadStatus();
        await this.loadPeers();
        
        // Start periodic updates
        this.startUpdates();
        
        // Setup event listeners
        this.setupEventListeners();
        
        console.log('✅ UI initialized successfully');
    }

    setupEventListeners() {
        // Enter key in message input
        document.getElementById('message-input').addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                this.sendMessage();
            }
        });

        // Enter key in invite code input
        document.getElementById('invite-code').addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                this.connectPeer();
            }
        });
    }

    startUpdates() {
        this.updateInterval = setInterval(async () => {
            await this.loadStatus();
            await this.loadPeers();
        }, 2000); // Update every 2 seconds
    }

    async apiCall(endpoint, options = {}) {
        try {
            const response = await fetch(`/api/${endpoint}`, {
                headers: {
                    'Content-Type': 'application/json',
                    ...options.headers
                },
                ...options
            });

            if (!response.ok) {
                throw new Error(`HTTP ${response.status}: ${response.statusText}`);
            }

            const data = await response.json();
            
            if (!data.success) {
                throw new Error(data.error || 'Unknown error');
            }

            return data.data;
        } catch (error) {
            console.error(`API call to ${endpoint} failed:`, error);
            this.showError(error.message);
            throw error;
        }
    }

    async loadProfile() {
        try {
            const profile = await this.apiCall('profile');
            this.updateProfileUI(profile);
        } catch (error) {
            console.error('Failed to load profile:', error);
        }
    }

    async loadStatus() {
        try {
            const status = await this.apiCall('status');
            this.updateStatusUI(status);
        } catch (error) {
            console.error('Failed to load status:', error);
        }
    }

    async loadPeers() {
        try {
            const peers = await this.apiCall('peers');
            this.peers = peers;
            this.updatePeersUI(peers);
        } catch (error) {
            console.error('Failed to load peers:', error);
        }
    }

    updateProfileUI(profile) {
        const profileInfo = document.getElementById('profile-info');
        profileInfo.innerHTML = `
            <p><strong>Name:</strong> ${profile.display_name}</p>
            <p><strong>ID:</strong> ${profile.short_id}</p>
            <p><strong>Public Key:</strong> ${profile.public_key.substring(0, 16)}...</p>
            <p><strong>Created:</strong> ${new Date(profile.created_at).toLocaleDateString()}</p>
        `;
    }

    updateStatusUI(status) {
        const connectionStatus = document.getElementById('connection-status');
        const peerCount = document.getElementById('peer-count');

        // Update connection status
        if (status.connected_peers > 0) {
            connectionStatus.textContent = '🟢 Connected';
            connectionStatus.className = 'status-indicator connected';
        } else {
            connectionStatus.textContent = '🟡 Waiting for peers...';
            connectionStatus.className = 'status-indicator waiting';
        }

        // Update peer count
        peerCount.textContent = `Peers: ${status.connected_peers}/${status.total_peers}`;
    }

    updatePeersUI(peers) {
        const peersList = document.getElementById('peers-list');
        const peerSelect = document.getElementById('peer-select');

        // Update peers list
        if (peers.length === 0) {
            peersList.innerHTML = '<p>No peers connected</p>';
        } else {
            peersList.innerHTML = peers.map(peer => `
                <div class="peer-item ${peer.status === 'Connected' ? 'connected' : 'disconnected'}" 
                     onclick="messengerUI.selectPeer('${peer.peer_id}')">
                    <strong>${peer.display_name || peer.peer_id.substring(0, 8)}</strong><br>
                    <small>${peer.peer_id.substring(0, 16)}...</small><br>
                    <small>Status: ${peer.status}</small>
                </div>
            `).join('');
        }

        // Update peer select dropdown
        peerSelect.innerHTML = '<option value="">Select a peer...</option>';
        peers.forEach(peer => {
            const option = document.createElement('option');
            option.value = peer.peer_id;
            option.textContent = peer.display_name || peer.peer_id.substring(0, 8);
            peerSelect.appendChild(option);
        });
    }

    selectPeer(peerId) {
        this.selectedPeer = peerId;
        document.getElementById('peer-select').value = peerId;
        
        // Enable message input
        const messageInput = document.getElementById('message-input');
        const sendButton = document.getElementById('send-button');
        
        messageInput.disabled = false;
        sendButton.disabled = false;
        
        // Load messages for this peer
        this.loadMessages(peerId);
    }

    async loadMessages(peerId) {
        try {
            const messages = await this.apiCall('messages');
            this.messages = messages;
            this.updateMessagesUI(messages);
        } catch (error) {
            console.error('Failed to load messages:', error);
        }
    }

    updateMessagesUI(messages) {
        const messagesContainer = document.getElementById('messages');
        
        if (messages.length === 0) {
            messagesContainer.innerHTML = `
                <div class="welcome-message">
                    <h4>No messages yet</h4>
                    <p>Start a conversation with ${this.selectedPeer ? 'this peer' : 'a peer'}!</p>
                </div>
            `;
            return;
        }

        messagesContainer.innerHTML = messages.map(message => `
            <div class="message ${message.from === 'me' ? 'sent' : 'received'}">
                <div class="message-content">${this.escapeHtml(message.content)}</div>
                <div class="timestamp">${new Date(message.timestamp).toLocaleTimeString()}</div>
            </div>
        `).join('');

        // Scroll to bottom
        messagesContainer.scrollTop = messagesContainer.scrollHeight;
    }

    async sendMessage() {
        if (!this.selectedPeer) {
            this.showError('Please select a peer first');
            return;
        }

        const messageInput = document.getElementById('message-input');
        const content = messageInput.value.trim();
        
        if (!content) {
            return;
        }

        try {
            await this.apiCall('messages', {
                method: 'POST',
                body: JSON.stringify({
                    peer_id: this.selectedPeer,
                    content: content
                })
            });

            // Clear input
            messageInput.value = '';
            
            // Reload messages
            await this.loadMessages(this.selectedPeer);
            
            this.showSuccess('Message sent successfully');
        } catch (error) {
            console.error('Failed to send message:', error);
        }
    }

    async connectPeer() {
        const inviteCode = document.getElementById('invite-code').value.trim();
        
        if (!inviteCode) {
            this.showError('Please enter an invite code');
            return;
        }

        try {
            await this.apiCall('connect', {
                method: 'POST',
                body: JSON.stringify({
                    invite_code: inviteCode
                })
            });

            // Clear input
            document.getElementById('invite-code').value = '';
            
            // Reload peers
            await this.loadPeers();
            
            this.showSuccess('Connected to peer successfully');
        } catch (error) {
            console.error('Failed to connect to peer:', error);
        }
    }

    async generateInvite() {
        const maxUses = parseInt(document.getElementById('max-uses').value) || 5;
        const expiresHours = parseInt(document.getElementById('expires-hours').value) || 24;

        try {
            const invite = await this.apiCall('invite', {
                method: 'POST',
                body: JSON.stringify({
                    max_uses: maxUses,
                    expires_hours: expiresHours
                })
            });

            const inviteResult = document.getElementById('invite-result');
            inviteResult.innerHTML = `
                <strong>Invite Code:</strong><br>
                <code>${invite.code}</code><br><br>
                <strong>Max Uses:</strong> ${invite.max_uses}<br>
                <strong>Expires:</strong> ${new Date(invite.expires_at).toLocaleString()}
            `;
            
            this.showSuccess('Invite generated successfully');
        } catch (error) {
            console.error('Failed to generate invite:', error);
        }
    }

    async disconnectPeer() {
        if (!this.selectedPeer) {
            this.showError('Please select a peer first');
            return;
        }

        try {
            await this.apiCall('disconnect', {
                method: 'POST',
                body: JSON.stringify({
                    peer_id: this.selectedPeer
                })
            });

            this.selectedPeer = null;
            document.getElementById('peer-select').value = '';
            document.getElementById('message-input').disabled = true;
            document.getElementById('send-button').disabled = true;
            
            // Reload peers
            await this.loadPeers();
            
            this.showSuccess('Disconnected from peer successfully');
        } catch (error) {
            console.error('Failed to disconnect from peer:', error);
        }
    }

    showSuccess(message) {
        this.showNotification(message, 'success');
    }

    showError(message) {
        this.showNotification(message, 'error');
    }

    showNotification(message, type) {
        // Create notification element
        const notification = document.createElement('div');
        notification.className = `notification ${type}`;
        notification.textContent = message;
        notification.style.cssText = `
            position: fixed;
            top: 20px;
            right: 20px;
            padding: 12px 20px;
            border-radius: 8px;
            color: white;
            font-weight: 500;
            z-index: 1000;
            animation: slideIn 0.3s ease;
            background: ${type === 'success' ? '#48bb78' : '#f56565'};
        `;

        document.body.appendChild(notification);

        // Remove after 3 seconds
        setTimeout(() => {
            notification.style.animation = 'slideOut 0.3s ease';
            setTimeout(() => {
                if (notification.parentNode) {
                    notification.parentNode.removeChild(notification);
                }
            }, 300);
        }, 3000);
    }

    escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }
}

// Global functions for onclick handlers
function connectPeer() {
    messengerUI.connectPeer();
}

function generateInvite() {
    messengerUI.generateInvite();
}

function sendMessage() {
    messengerUI.sendMessage();
}

function selectPeer() {
    const peerSelect = document.getElementById('peer-select');
    messengerUI.selectPeer(peerSelect.value);
}

// Initialize the UI when the page loads
let messengerUI;
document.addEventListener('DOMContentLoaded', () => {
    messengerUI = new MessengerUI();
});

// Add CSS animations
const style = document.createElement('style');
style.textContent = `
    @keyframes slideIn {
        from { transform: translateX(100%); opacity: 0; }
        to { transform: translateX(0); opacity: 1; }
    }
    
    @keyframes slideOut {
        from { transform: translateX(0); opacity: 1; }
        to { transform: translateX(100%); opacity: 0; }
    }
`;
document.head.appendChild(style); 