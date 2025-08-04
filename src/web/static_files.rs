//! Static file handlers for the web interface

use axum::{
    extract::Path,
    response::{Html, Response},
    http::StatusCode,
};

/// Serve the main HTML page
pub async fn index() -> Html<&'static str> {
    Html(include_str!("../../static/index.html"))
}

/// Serve static files
pub async fn static_files(Path(path): Path<String>) -> Response {
    let path = path.trim_start_matches('/');
    
    match path {
        "style.css" => {
            let css = include_str!("../../static/style.css");
            Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "text/css")
                .body(css.into())
                .unwrap()
        }
        "script.js" => {
            let js = include_str!("../../static/script.js");
            Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/javascript")
                .body(js.into())
                .unwrap()
        }
        _ => {
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body("File not found".into())
                .unwrap()
        }
    }
} 