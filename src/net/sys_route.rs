use anyhow::Result;
use ipnet::IpNet;

#[cfg(target_os = "windows")]
const NRPT_COMMENT: &str = "open-cisco-zta";

pub struct SystemRouteManager {
    tun_dev: String,
}

impl SystemRouteManager {
    pub fn new(tun_dev: &str) -> Self {
        Self {
            tun_dev: tun_dev.to_string(),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn apply_routes(&self, cidrs: &[IpNet]) -> Result<()> {
        // Add interface to trusted zone in firewalld if firewalld is active
        let _ = self.run_cmd("firewall-cmd", &["--zone=trusted", "--add-interface", &self.tun_dev]);

        tracing::info!("Adding Fake-IP route 198.18.0.0/15 via {}", self.tun_dev);
        self.run_cmd("ip", &["route", "replace", "198.18.0.0/15", "dev", &self.tun_dev])?;
        tracing::info!("Adding Fake-IPv6 route {} via {}", crate::net::fakeip::FAKE_V6_NET, self.tun_dev);
        self.run_cmd("ip", &["-6", "route", "replace", crate::net::fakeip::FAKE_V6_NET, "dev", &self.tun_dev])?;

        for cidr in cidrs {
            let cidr_str = cidr.to_string();
            tracing::debug!("Adding corporate CIDR route {} via {}", cidr_str, self.tun_dev);
            let _ = match cidr {
                IpNet::V4(_) => self.run_cmd("ip", &["route", "replace", &cidr_str, "dev", &self.tun_dev]),
                IpNet::V6(_) => self.run_cmd("ip", &["-6", "route", "replace", &cidr_str, "dev", &self.tun_dev]),
            };
        }

        Ok(())
    }

    /// Assigns the synthetic IPv6 ULA to the TUN interface. Kept outside
    /// `TunDevice::new` because the `tun` crate only configures IPv4 addresses;
    /// `ip -6 addr replace` / `netsh ... add address` are idempotent enough to
    /// be re-run on every network-change recovery.
    #[cfg(target_os = "linux")]
    pub fn configure_ipv6(&self, v6_addr: &str) -> Result<()> {
        let addr = format!("{}/64", v6_addr);
        self.run_cmd("ip", &["-6", "addr", "replace", &addr, "dev", &self.tun_dev])
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    pub fn configure_ipv6(&self, _v6_addr: &str) -> Result<()> {
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    pub fn apply_routes(&self, _cidrs: &[IpNet]) -> Result<()> {
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn configure_split_dns(&self, dns_ip: &str, search_domains: &[String]) -> Result<()> {
        tracing::info!(
            "Configuring Split-DNS in systemd-resolved for {} -> DNS: {}",
            self.tun_dev,
            dns_ip
        );

        let _ = self.run_cmd("resolvectl", &["dns", &self.tun_dev, dns_ip]);

        if !search_domains.is_empty() {
            let mut domain_args = vec!["domain", &self.tun_dev];
            let domain_strings: Vec<String> = search_domains
                .iter()
                .map(|d| {
                    let clean = d.trim_start_matches("*.").trim();
                    format!("~{}", clean)
                })
                .collect();

            for d in &domain_strings {
                domain_args.push(d.as_str());
            }

            tracing::info!(
                "Setting search domains on {}: {:?}",
                self.tun_dev,
                domain_strings
            );
            let _ = self.run_cmd("resolvectl", &domain_args);
        }

        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    pub fn configure_split_dns(&self, _dns_ip: &str, _search_domains: &[String]) -> Result<()> {
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn cleanup(&self) -> Result<()> {
        tracing::info!("Cleaning up network interface {}", self.tun_dev);
        let _ = self.run_cmd("firewall-cmd", &["--zone=trusted", "--remove-interface", &self.tun_dev]);
        let _ = self.run_cmd("ip", &["link", "set", "dev", &self.tun_dev, "down"]);
        let _ = self.run_cmd("ip", &["link", "delete", &self.tun_dev]);
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    pub fn cleanup(&self) -> Result<()> {
        Ok(())
    }

    #[cfg(target_os = "windows")]
    pub fn apply_routes(&self, cidrs: &[IpNet]) -> Result<()> {
        // `netsh ... add route` is not idempotent: calling it twice for the
        // same prefix fails. Route re-application now happens on every network
        // change (see `netwatch`), so drop our prefixes first and re-add them.
        self.delete_route("198.18.0.0/15");
        self.delete_route_v6(crate::net::fakeip::FAKE_V6_NET);
        for cidr in cidrs {
            match cidr {
                IpNet::V4(v4) => self.delete_route(&v4.to_string()),
                IpNet::V6(v6) => self.delete_route_v6(&v6.to_string()),
            }
        }

        tracing::info!("Adding Fake-IP route 198.18.0.0/15 via {}", self.tun_dev);
        self.run_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "add",
                "route",
                "prefix=198.18.0.0/15",
                &format!("interface={}", self.tun_dev),
                "nexthop=0.0.0.0",
                "store=active",
            ],
        )?;

        tracing::info!(
            "Adding Fake-IPv6 route {} via {}",
            crate::net::fakeip::FAKE_V6_NET,
            self.tun_dev
        );
        let _ = self.run_cmd(
            "netsh",
            &[
                "interface",
                "ipv6",
                "add",
                "route",
                &format!("prefix={}", crate::net::fakeip::FAKE_V6_NET),
                &format!("interface={}", self.tun_dev),
                "nexthop=::",
                "store=active",
            ],
        );

        for cidr in cidrs {
            let cidr_str = cidr.to_string();
            tracing::debug!("Adding corporate CIDR route {} via {}", cidr_str, self.tun_dev);
            let _ = match cidr {
                IpNet::V4(_) => self.run_cmd(
                    "netsh",
                    &[
                        "interface",
                        "ipv4",
                        "add",
                        "route",
                        &format!("prefix={}", cidr_str),
                        &format!("interface={}", self.tun_dev),
                        "nexthop=0.0.0.0",
                        "store=active",
                    ],
                ),
                IpNet::V6(_) => self.run_cmd(
                    "netsh",
                    &[
                        "interface",
                        "ipv6",
                        "add",
                        "route",
                        &format!("prefix={}", cidr_str),
                        &format!("interface={}", self.tun_dev),
                        "nexthop=::",
                        "store=active",
                    ],
                ),
            };
        }

        Ok(())
    }

    #[cfg(target_os = "windows")]
    pub fn configure_ipv6(&self, v6_addr: &str) -> Result<()> {
        // Drop a previous assignment first: netsh has no "replace" for
        // addresses and would otherwise log an error on every recovery.
        let addr = format!("{}/64", v6_addr);
        let _ = self.run_cmd(
            "netsh",
            &[
                "interface",
                "ipv6",
                "delete",
                "address",
                &format!("interface={}", self.tun_dev),
                &format!("address={}", addr),
                "store=active",
            ],
        );
        self.run_cmd(
            "netsh",
            &[
                "interface",
                "ipv6",
                "add",
                "address",
                &format!("interface={}", self.tun_dev),
                &format!("address={}", addr),
                "store=active",
            ],
        )
    }

    #[cfg(target_os = "windows")]
    pub fn configure_split_dns(&self, dns_ip: &str, search_domains: &[String]) -> Result<()> {
        // Drop rules left behind by a previous run that did not shut down cleanly
        self.remove_nrpt_rules();

        let namespaces: Vec<String> = search_domains
            .iter()
            .map(|d| d.trim_start_matches("*.").trim().to_string())
            .filter(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'))
            .flat_map(|d| [format!("'.{}'", d), format!("'{}'", d)])
            .collect();

        if namespaces.is_empty() {
            return Ok(());
        }

        tracing::info!(
            "Configuring Split-DNS (NRPT) for {} -> DNS: {}",
            self.tun_dev,
            dns_ip
        );
        self.run_cmd(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "Add-DnsClientNrptRule -Namespace {} -NameServers '{}' -Comment '{}'; Clear-DnsClientCache",
                    namespaces.join(","),
                    dns_ip,
                    NRPT_COMMENT
                ),
            ],
        )
    }

    #[cfg(target_os = "windows")]
    pub fn cleanup(&self) -> Result<()> {
        tracing::info!("Cleaning up network interface {}", self.tun_dev);
        self.remove_nrpt_rules();
        let _ = self.run_cmd(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "Get-NetRoute -InterfaceAlias '{}' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue",
                    self.tun_dev
                ),
            ],
        );
        Ok(())
    }

    /// IPv6 twin of `delete_route`. Failure is expected on the first run.
    #[cfg(target_os = "windows")]
    fn delete_route_v6(&self, prefix: &str) {
        let args = [
            "interface",
            "ipv6",
            "delete",
            "route",
            &format!("prefix={}", prefix),
            &format!("interface={}", self.tun_dev),
        ];
        match std::process::Command::new("netsh").args(args).output() {
            Ok(out) if !out.status.success() => {
                tracing::debug!(
                    "netsh delete ipv6 route {} on {} was a no-op",
                    prefix,
                    self.tun_dev
                );
            }
            Ok(_) => {}
            Err(e) => tracing::debug!("netsh delete ipv6 route {} failed: {}", prefix, e),
        }
    }

    /// Removes a route we may or may not have installed. Failure is expected
    /// (first run) and therefore logged at debug level only.
    #[cfg(target_os = "windows")]
    fn delete_route(&self, prefix: &str) {
        let args = [
            "interface",
            "ipv4",
            "delete",
            "route",
            &format!("prefix={}", prefix),
            &format!("interface={}", self.tun_dev),
        ];
        match std::process::Command::new("netsh").args(args).output() {
            Ok(out) if !out.status.success() => {
                tracing::debug!(
                    "netsh delete route {} on {} was a no-op ({})",
                    prefix,
                    self.tun_dev,
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            Ok(_) => {}
            Err(e) => tracing::debug!("netsh delete route {} failed to run: {}", prefix, e),
        }
    }

    #[cfg(target_os = "windows")]
    fn remove_nrpt_rules(&self) {
        let _ = self.run_cmd(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{}' }} | Remove-DnsClientNrptRule -Force; Clear-DnsClientCache",
                    NRPT_COMMENT
                ),
            ],
        );
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<()> {
        use anyhow::Context;
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .with_context(|| format!("Failed to execute command: {} {:?}", program, args))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Best-effort callers discard the error with `let _ =`, so keep a
            // warning here; critical `?` callers also get the context.
            tracing::warn!(
                "Command {} {:?} returned exit code {:?}: {}",
                program,
                args,
                output.status.code(),
                stderr.trim()
            );
            anyhow::bail!(
                "Command {} {:?} failed with exit code {:?}: {}",
                program,
                args,
                output.status.code(),
                stderr.trim()
            );
        }
        Ok(())
    }
}
