//! Binary entry point: parse the CLI, initialize shared state, dispatch.
//!
//! The command surface lives in [`cli`], the implementations in [`commands`].
//! Nothing else belongs in this file — it exists to wire the two together.

mod cli;
mod commands;

use anyhow::Result;
use clap::Parser;
use open_cisco_zta::config::ConfigManager;
use open_cisco_zta::dataplane::proxy_auth;
use tracing_subscriber::EnvFilter;

use cli::{Cli, Commands};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let config_mgr = if let Some(dir) = cli.config_dir {
        ConfigManager::with_dir(dir)
    } else {
        ConfigManager::new()
    };

    proxy_auth::init(config_mgr.base_dir());
    open_cisco_zta::dataplane::proxy_cookies::init(config_mgr.base_dir());
    open_cisco_zta::dataplane::token_cache::init(config_mgr.base_dir());

    // Non-blocking update check:
    // 1. Read existing cached release version (instant disk read).
    let cached_update = open_cisco_zta::control::get_cached_update(config_mgr.base_dir());
    // 2. If cache is stale (>24h), spawn a background check task.
    let update_task = open_cisco_zta::control::spawn_background_check(config_mgr.base_dir().to_path_buf());

    let res = match cli.command {
        Commands::Status => commands::diag::cmd_status(&config_mgr).await,
        Commands::RenewalStatus => commands::diag::cmd_renewal_status(&config_mgr).await,
        Commands::IdentityCheck => commands::enrollment::cmd_identity_check(&config_mgr),
        Commands::DevReg { reuse_id } => commands::enrollment::cmd_devreg(&config_mgr, reuse_id).await,
        Commands::DhaInit { pubkey, new_key, os_profile } => {
            commands::enrollment::cmd_dha_init(&config_mgr, pubkey.as_deref(), new_key, os_profile).await
        }
        Commands::DhaRegister { reg_sig, reg_sig_key } => {
            commands::enrollment::cmd_dha_register(&config_mgr, &reg_sig, &reg_sig_key).await
        }
        Commands::DhaDone { jwt, path, body, url, htu, ath, elbdr, enrollment_id, auth, reg_sig_key } => {
            commands::enrollment::cmd_dha_done(&config_mgr, jwt.as_deref(), &path, &body, url.as_deref(), htu.as_deref(), &ath, elbdr, enrollment_id.as_deref(), &auth, reg_sig_key.as_deref()).await
        }
        Commands::Sync => commands::diag::cmd_sync(&config_mgr).await,
        Commands::Acme { reg_sig_key } => commands::acme::cmd_acme(&config_mgr, &reg_sig_key).await,
        Commands::AcmeRenew {
            device_id,
            enrollment_id,
            key_container,
            key_provider,
            leaf_cert,
            intermediate_cert,
            output_dir,
            challenge_type,
        } => {
            commands::acme::cmd_acme_renew(
                &config_mgr,
                device_id.as_deref(),
                enrollment_id.as_deref(),
                key_container.as_deref(),
                key_provider.as_deref(),
                leaf_cert.as_deref(),
                intermediate_cert.as_deref(),
                output_dir.as_deref(),
                &challenge_type,
            )
            .await
        }
        Commands::AcmeInstall {
            cert,
            key,
            dry_run,
        } => {
            commands::acme::cmd_acme_install(
                &config_mgr,
                cert.as_deref(),
                key.as_deref(),
                dry_run,
            )
            .await
        }
        Commands::PosturePost { device_id } => {
            commands::diag::cmd_posture_post(&config_mgr, device_id.as_deref()).await
        }
        Commands::TokenGrant {
            grant,
            code,
            host,
            path,
        } => {
            commands::diag::cmd_token_grant(
                &config_mgr,
                &grant,
                code.as_deref(),
                host.as_deref(),
                path.as_deref(),
            )
            .await
        }
        Commands::Run {
            proxy_only,
            socks_addr,
            dns_addr,
            upstream_dns,
            tun_name,
            tun_ip,
            tun_ipv6,
            no_ipv6,
            os_profile,
            force,
        } => {
            commands::run::cmd_run(
                &config_mgr,
                proxy_only,
                socks_addr,
                dns_addr,
                upstream_dns,
                tun_name,
                tun_ip,
                tun_ipv6,
                no_ipv6,
                os_profile,
                force,
            )
            .await
        }
        Commands::Enroll {
            token,
            token_file,
            os_profile,
            allow_root,
            new_id,
            force_reregister,
        } => {
            commands::enrollment::cmd_enroll(
                &config_mgr,
                token,
                token_file,
                os_profile,
                allow_root,
                new_id,
                force_reregister,
            )
            .await
        }
        Commands::ImportOfficial { enrollment, config } => {
            commands::diag::cmd_import_official(&config_mgr, enrollment, config).await
        }
        Commands::Auth { token_file } => commands::auth::cmd_auth(&config_mgr, token_file).await,
        Commands::TpmCreateKey {
            out_dir,
            suffix,
            force,
            sign_test,
        } => commands::tpm::cmd_tpm_create_key(out_dir, suffix, force, sign_test).await,
        Commands::AcmeCreateKey {
            container,
            provider,
            machine,
            force,
        } => commands::acme::cmd_acme_create_key(&container, &provider, machine, force).await,
        Commands::Reauth {
            timeout,
            no_browser,
            token_file,
        } => commands::auth::cmd_reauth(&config_mgr, timeout, no_browser, token_file).await,
        Commands::Pause {
            config,
            duration,
            reason,
        } => commands::policy::cmd_pause(&config_mgr, config, duration, reason).await,
        Commands::Unpause { config } => commands::policy::cmd_unpause(&config_mgr, config).await,
        Commands::PauseStatus => commands::policy::cmd_pause_list(&config_mgr).await,
        Commands::Reenroll {
            token,
            os_profile,
            allow_root,
            dry_run,
        } => {
            commands::policy::cmd_reenroll(&config_mgr, token, os_profile, allow_root, dry_run).await
        }
        Commands::DiagExport {
            output,
            flowlog_bytes,
            log_tail_lines,
        } => {
            commands::diag::cmd_diag_export(&config_mgr, output, flowlog_bytes, log_tail_lines).await
        }
    };

    // Allow a brief window (up to 400ms) for background update task to finish saving cache if pending
    if let Some(task) = update_task {
        let _ = tokio::time::timeout(std::time::Duration::from_millis(400), task).await;
    }

    // Display update banner if a newer version is known
    let latest_to_notify = cached_update.or_else(|| open_cisco_zta::control::get_cached_update(config_mgr.base_dir()));
    if let Some(latest_ver) = latest_to_notify {
        open_cisco_zta::control::print_update_banner(&latest_ver);
    }

    res
}
