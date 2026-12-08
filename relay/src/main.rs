use keystone_relay::{serve, Config};
use tracing::{error, info};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            error!("{e}");
            std::process::exit(2);
        }
    };
    if config.allowed_origins.is_empty() {
        info!("no allowed origins configured: browsers on other origins cannot create rooms");
    }
    if config.legacy_rooms {
        info!("legacy rooms are on: ids the relay did not issue are served without secrets");
    }

    let listener = match tokio::net::TcpListener::bind(config.bind).await {
        Ok(l) => l,
        Err(e) => {
            error!("cannot listen on {}: {e}", config.bind);
            std::process::exit(1);
        }
    };
    info!("keystone-relay listening on {}", config.bind);
    if let Err(e) = serve(listener, config).await {
        error!("relay stopped: {e}");
        std::process::exit(1);
    }
}
