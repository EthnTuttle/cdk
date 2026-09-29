use std::net::SocketAddr;
use std::sync::Arc;

use axum::routing::{get, post};
use axum::{middleware, Router};

use crate::web::csrf::ensure_csrf_token;
use crate::web::guard::{guard_request, HostPolicy};
use crate::web::handlers::{
    api_close_channel, api_connect_peer, api_get_address, api_get_balance, api_get_status,
    api_list_channels, api_list_payments, api_list_peers, api_open_channel, api_payments_summary,
    api_send_onchain, balance_page, channels_page, close_channel_page, dashboard,
    force_close_channel_page, get_new_address, invoices_page, onchain_confirm_page, onchain_page,
    open_channel_page, payments_page, post_close_channel, post_confirm_onchain, post_create_bolt11,
    post_create_bolt12, post_force_close_channel, post_open_channel, post_pay_bolt11,
    post_pay_bolt12, post_send_onchain, send_payments_page, AppState,
};
use crate::web::static_files::static_handler;
use crate::CdkLdkNode;

pub struct WebServer {
    pub node: Arc<CdkLdkNode>,
}

impl WebServer {
    pub fn new(node: Arc<CdkLdkNode>) -> Self {
        Self { node }
    }

    /// Build the router, accepting `Host` values allowed by `host_policy`.
    pub fn create_router(&self, host_policy: HostPolicy) -> Router {
        let state = AppState {
            node: self.node.clone(),
        };

        tracing::debug!("Serving static files from embedded assets");

        Router::new()
            // JSON API endpoints
            .route("/api/status", get(api_get_status))
            .route("/api/wallet/address", get(api_get_address))
            .route("/api/wallet/balance", get(api_get_balance))
            .route("/api/wallet/send", post(api_send_onchain))
            .route("/api/peers", get(api_list_peers))
            .route("/api/peers/connect", post(api_connect_peer))
            .route("/api/channels", get(api_list_channels))
            .route("/api/channels/open", post(api_open_channel))
            .route("/api/channels/close", post(api_close_channel))
            .route("/api/payments", get(api_list_payments))
            .route("/api/payments/summary", get(api_payments_summary))
            // Dashboard
            .route("/", get(dashboard))
            // Balance and onchain operations
            .route("/balance", get(balance_page))
            .route("/onchain", get(onchain_page))
            .route("/onchain/send", post(post_send_onchain))
            .route(
                "/onchain/confirm",
                get(onchain_confirm_page).post(post_confirm_onchain),
            )
            .route("/onchain/new-address", post(get_new_address))
            // Channel management
            .route("/channels", get(channels_page))
            .route("/channels/open", get(open_channel_page))
            .route("/channels/open", post(post_open_channel))
            .route("/channels/close", get(close_channel_page))
            .route("/channels/close", post(post_close_channel))
            .route("/channels/force-close", get(force_close_channel_page))
            .route("/channels/force-close", post(post_force_close_channel))
            // Invoice creation
            .route("/invoices", get(invoices_page))
            .route("/invoices/bolt11", post(post_create_bolt11))
            .route("/invoices/bolt12", post(post_create_bolt12))
            // Payment sending and history
            .route("/payments", get(payments_page))
            .route("/payments/send", get(send_payments_page))
            .route("/payments/bolt11", post(post_pay_bolt11))
            .route("/payments/bolt12", post(post_pay_bolt12))
            // Static files - now embedded
            .route("/static/{*file}", get(static_handler))
            .layer(middleware::from_fn(ensure_csrf_token))
            // Outermost: reject forged browser requests before anything runs.
            .layer(middleware::from_fn_with_state(host_policy, guard_request))
            .with_state(state)
    }

    pub async fn serve(&self, addr: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
        let app = self.create_router(HostPolicy::for_bind_addr(addr));

        tracing::info!("Starting web server on {}", addr);
        let listener = tokio::net::TcpListener::bind(addr).await?;

        tracing::info!("Web interface available at: http://{}", addr);
        axum::serve(listener, app).await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn production_router_does_not_use_permissive_cors() {
        let server_source = include_str!("server.rs");

        assert!(!server_source.contains(concat!("CorsLayer", "::permissive")));
    }
}
