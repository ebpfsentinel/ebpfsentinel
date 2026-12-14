//! The OSS commands, one arm per subcommand, each calling the agent's API.

use anyhow::Result;

use super::api_client::{self, ApiClient};
use super::args::{
    AlertsCommand, AliasesCommand, AttestationCommand, AuditCommand, BlacklistAction,
    CaptureCommand, Command, ConfigCommand, DdosCommand, DlpCommand, DnsCommand, DomainsCommand,
    EbpfCommand, ExposureCommand, FeedsAction, FingerprintsCommand, FirewallCommand, FlowsAction,
    GeoipCommand, HostRulesCommand, IdsCommand, IpsCommand, L7Command, LbCommand, LearningCommand,
    MitreCommand, NatCommand, NetpolCommand, NptV6Command, OverlayCommand, ProcessesCommand,
    QosCommand, RatelimitCommand, ResponsesCommand, RoutingCommand, SurfaceCommand,
    ThreatintelCommand, TlsCommand, ZonesCommand,
};
use super::commands;
use super::{Cli, ConntrackAction};

#[allow(clippy::too_many_lines)]
pub(super) async fn run_oss(mut cli: Cli) -> Result<Option<Cli>> {
    let output = cli.output;

    let ran = match cli.command.take() {
        Some(Command::Version) => {
            println!("ebpfsentinel-agent {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }

        Some(Command::Uninstall { warden_sock }) => {
            let outcome = crate::uninstall::run(warden_sock)?;
            println!("{}", crate::uninstall::report(&outcome));
            Ok(())
        }

        Some(Command::WardenPolicy { output_file }) => {
            let policy = crate::warden_policy::derive_from_file(std::path::Path::new(&cli.config))?;
            crate::warden_policy::write(&policy, output_file.as_deref())
        }

        Some(Command::Stop { conn, reason }) => {
            let client = ApiClient::new(&conn.host, conn.port, cli.token);
            commands::cmd_stop(&client, reason.as_deref(), output).await
        }

        Some(Command::Status { conn }) => {
            let client = ApiClient::new(&conn.host, conn.port, cli.token);
            commands::cmd_status_enhanced(&client, output).await
        }

        Some(Command::Identity { conn }) => {
            let client = ApiClient::new(&conn.host, conn.port, cli.token);
            commands::cmd_identity(&client, output).await
        }

        Some(Command::Health { conn, probe }) => {
            let client = ApiClient::new(&conn.host, conn.port, cli.token);
            match probe {
                Some(kind) => commands::cmd_health_probe(&client, kind).await,
                None => commands::cmd_health(&client, output).await,
            }
        }

        Some(Command::Metrics { conn }) => {
            let client = ApiClient::new(&conn.host, conn.port, cli.token);
            commands::cmd_metrics(&client).await
        }

        Some(Command::Watch {
            conn,
            interval,
            component,
            severity,
        }) => {
            let client = ApiClient::new(&conn.host, conn.port, cli.token);
            commands::cmd_watch(&client, interval, component.as_deref(), severity.as_deref()).await
        }

        Some(Command::Top { conn, limit, sort }) => {
            let client = ApiClient::new(&conn.host, conn.port, cli.token);
            commands::cmd_top(&client, limit, &sort, output).await
        }

        Some(Command::Flows {
            action,
            conn,
            limit,
        }) => {
            let client = ApiClient::new(&conn.host, conn.port, cli.token);
            match action {
                Some(FlowsAction::Export) => commands::cmd_flow_export(&client, output).await,
                Some(FlowsAction::Services { minutes }) => {
                    commands::cmd_service_graph(&client, minutes, output).await
                }
                None => commands::cmd_flows(&client, limit, output).await,
            }
        }

        Some(Command::Score { conn, alert_limit }) => {
            let client = ApiClient::new(&conn.host, conn.port, cli.token);
            commands::cmd_score(&client, alert_limit, output).await
        }

        Some(Command::Investigate {
            conn,
            ip,
            pid,
            alert_limit,
        }) => {
            let client = ApiClient::new(&conn.host, conn.port, cli.token);
            match (pid, ip) {
                (Some(pid), _) => {
                    commands::cmd_investigate_process(&client, pid, alert_limit, output).await
                }
                (None, Some(ip)) => {
                    commands::cmd_investigate(&client, &ip, alert_limit, output).await
                }
                (None, None) => anyhow::bail!("investigate needs an IP address or --pid"),
            }
        }

        Some(Command::Learning(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                LearningCommand::Start {
                    duration,
                    cgroup,
                    exe,
                    unit,
                    container,
                } => {
                    commands::cmd_learning_start(
                        &client, duration, cgroup, exe, unit, container, output,
                    )
                    .await
                }
                LearningCommand::List => commands::cmd_learning_list(&client, output).await,
                LearningCommand::Status { id } => {
                    commands::cmd_learning_status(&client, id, output).await
                }
                LearningCommand::Stop { id } => {
                    commands::cmd_learning_stop(&client, id, output).await
                }
                LearningCommand::Edges { id } => {
                    commands::cmd_learning_edges(&client, id, output).await
                }
                LearningCommand::Policy { id, output_file } => {
                    commands::cmd_learning_policy(&client, id, output_file, output).await
                }
                LearningCommand::Segmentation { id, output_file } => {
                    commands::cmd_learning_segmentation(&client, id, output_file, output).await
                }
            }
        }

        Some(Command::Netpol(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                NetpolCommand::Replay { file, limit } => {
                    commands::cmd_netpol_replay(&client, &file, limit, output).await
                }
            }
        }

        Some(Command::Trace {
            conn,
            dst,
            dport,
            src,
            sport,
            proto,
            direction,
            workload,
        }) => {
            let client = ApiClient::new(&conn.host, conn.port, cli.token);
            let body = api_client::TraceBody {
                src_ip: src,
                dst_ip: dst,
                src_port: sport,
                dst_port: dport,
                protocol: proto,
                direction: Some(direction),
                workload,
            };
            commands::cmd_trace(&client, &body, output).await
        }

        Some(Command::Conntrack { action, conn }) => {
            let client = ApiClient::new(&conn.host, conn.port, cli.token);
            match action {
                ConntrackAction::Watch { interval } => {
                    commands::cmd_conntrack_watch(&client, interval).await
                }
                ConntrackAction::List { limit } => {
                    commands::cmd_conntrack_list(&client, limit, output).await
                }
                ConntrackAction::Status => commands::cmd_conntrack_status(&client, output).await,
                ConntrackAction::Flush => commands::cmd_conntrack_flush(&client, output).await,
            }
        }

        Some(Command::Firewall(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                FirewallCommand::List => commands::cmd_firewall_list(&client, output).await,
                FirewallCommand::Add { json } => {
                    commands::cmd_firewall_add(&client, &json, output).await
                }
                FirewallCommand::Delete { id } => commands::cmd_firewall_delete(&client, &id).await,
                FirewallCommand::Workload => commands::cmd_firewall_workload(&client, output).await,
                FirewallCommand::Shadow => commands::cmd_firewall_shadow(&client, output).await,
                FirewallCommand::Fqdn => commands::cmd_firewall_fqdn(&client, output).await,
                FirewallCommand::Labels => commands::cmd_firewall_labels(&client, output).await,
                FirewallCommand::Reach {
                    pid,
                    exe,
                    unit,
                    container_id,
                    container_name,
                } => {
                    commands::cmd_firewall_reach(
                        &client,
                        pid,
                        exe,
                        unit,
                        container_id,
                        container_name,
                        output,
                    )
                    .await
                }
            }
        }

        Some(Command::L7(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                L7Command::List => commands::cmd_l7_list(&client, output).await,
                L7Command::Add { json } => commands::cmd_l7_add(&client, &json, output).await,
                L7Command::Delete { id } => commands::cmd_l7_delete(&client, &id).await,
            }
        }

        Some(Command::Ips(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                IpsCommand::List => commands::cmd_ips_list(&client, output).await,
                IpsCommand::Blacklist { action } => match action {
                    None => commands::cmd_ips_blacklist(&client, output).await,
                    Some(BlacklistAction::Add {
                        ip,
                        reason,
                        ttl_secs,
                    }) => {
                        commands::cmd_ips_blacklist_add(
                            &client,
                            &ip,
                            reason.as_deref(),
                            ttl_secs,
                            output,
                        )
                        .await
                    }
                    Some(BlacklistAction::Delete { ip }) => {
                        commands::cmd_ips_blacklist_delete(&client, &ip, output).await
                    }
                },
                IpsCommand::DomainBlocks => commands::cmd_ips_domain_blocks(&client, output).await,
                IpsCommand::SetMode { id, mode } => {
                    commands::cmd_ips_set_mode(&client, &id, &mode).await
                }
            }
        }

        Some(Command::Ratelimit(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                RatelimitCommand::List => commands::cmd_ratelimit_list(&client, output).await,
                RatelimitCommand::Add { json } => {
                    commands::cmd_ratelimit_add(&client, &json, output).await
                }
                RatelimitCommand::Delete { id } => {
                    commands::cmd_ratelimit_delete(&client, &id).await
                }
            }
        }

        Some(Command::Threatintel(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                ThreatintelCommand::Status => {
                    commands::cmd_threatintel_status(&client, output).await
                }
                ThreatintelCommand::Iocs => commands::cmd_threatintel_iocs(&client, output).await,
                ThreatintelCommand::Urls => commands::cmd_threatintel_urls(&client, output).await,
                ThreatintelCommand::Feeds { action } => match action {
                    None => commands::cmd_threatintel_feeds(&client, output).await,
                    Some(FeedsAction::Refresh { feed_id }) => {
                        commands::cmd_threatintel_feeds_refresh(&client, feed_id.as_deref(), output)
                            .await
                    }
                },
            }
        }

        Some(Command::Alerts(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                AlertsCommand::List {
                    component,
                    severity,
                    tactic,
                    technique,
                    status,
                    assignee,
                    unassigned,
                    limit,
                    offset,
                } => {
                    let triage = api_client::TriageFilter {
                        status,
                        assignee,
                        unassigned,
                    };
                    commands::cmd_alerts_list(
                        &client,
                        component.as_deref(),
                        severity.as_deref(),
                        tactic.as_deref(),
                        technique.as_deref(),
                        &triage,
                        limit,
                        offset,
                        output,
                    )
                    .await
                }
                AlertsCommand::Triage {
                    ids,
                    status,
                    assign,
                    unassign,
                    note,
                    author,
                } => {
                    let change = api_client::TriageBody {
                        status,
                        assign,
                        unassign,
                        note,
                        author,
                    };
                    commands::cmd_alerts_triage(&client, &ids, change, output).await
                }
                AlertsCommand::Show { id } => commands::cmd_alerts_show(&client, &id, output).await,
                AlertsCommand::MarkFp { id } => {
                    commands::cmd_alerts_mark_fp(&client, &id, output).await
                }
                AlertsCommand::Stats { limit } => {
                    commands::cmd_alerts_stats(&client, limit, output).await
                }
            }
        }

        Some(Command::Audit(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                AuditCommand::Logs {
                    component,
                    action,
                    limit,
                    offset,
                } => {
                    commands::cmd_audit_logs(
                        &client,
                        component.as_deref(),
                        action.as_deref(),
                        limit,
                        offset,
                        output,
                    )
                    .await
                }
                AuditCommand::History { id } => {
                    commands::cmd_audit_history(&client, &id, output).await
                }
            }
        }

        Some(Command::Dns(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                DnsCommand::Cache {
                    domain,
                    ip,
                    page,
                    page_size,
                } => {
                    commands::cmd_dns_cache(
                        &client,
                        domain.as_deref(),
                        ip.as_deref(),
                        page,
                        page_size,
                        output,
                    )
                    .await
                }
                DnsCommand::Status => commands::cmd_dns_status(&client, output).await,
                DnsCommand::Stats => commands::cmd_dns_stats(&client, output).await,
                DnsCommand::Blocklist => commands::cmd_dns_blocklist(&client, output).await,
                DnsCommand::Flush => commands::cmd_dns_flush(&client, output).await,
            }
        }

        Some(Command::Ddos(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                DdosCommand::Status => commands::cmd_ddos_status(&client, output).await,
                DdosCommand::Attacks => commands::cmd_ddos_attacks(&client, output).await,
                DdosCommand::History { limit } => {
                    commands::cmd_ddos_history(&client, limit, output).await
                }
                DdosCommand::Policies => commands::cmd_ddos_policies(&client, output).await,
                DdosCommand::Add { json } => commands::cmd_ddos_add(&client, &json, output).await,
                DdosCommand::Delete { id } => commands::cmd_ddos_delete(&client, &id).await,
            }
        }

        Some(Command::Domains(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                DomainsCommand::Reputation {
                    domain,
                    min_score,
                    page,
                    page_size,
                } => {
                    commands::cmd_domains_reputation(
                        &client,
                        domain.as_deref(),
                        min_score,
                        page,
                        page_size,
                        output,
                    )
                    .await
                }
                DomainsCommand::Block { domain } => {
                    commands::cmd_domains_block(&client, &domain, output).await
                }
                DomainsCommand::Unblock { domain } => {
                    commands::cmd_domains_unblock(&client, &domain, output).await
                }
            }
        }

        Some(Command::Lb(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                LbCommand::Status => commands::cmd_lb_status(&client, output).await,
                LbCommand::Services => commands::cmd_lb_services(&client, output).await,
                LbCommand::Service { id } => commands::cmd_lb_service(&client, &id, output).await,
                LbCommand::Add { json } => commands::cmd_lb_add(&client, &json, output).await,
                LbCommand::Delete { id } => commands::cmd_lb_delete(&client, &id).await,
                LbCommand::Vips => commands::cmd_lb_vips(&client, output).await,
                LbCommand::Bgp => commands::cmd_lb_bgp(&client, output).await,
                LbCommand::Announce { json } => {
                    commands::cmd_lb_announce(&client, &json, output).await
                }
                LbCommand::Grant { seconds } => {
                    commands::cmd_lb_grant(&client, seconds, output).await
                }
            }
        }

        Some(Command::Qos(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                QosCommand::Status => commands::cmd_qos_status(&client, output).await,
                QosCommand::Shaping => commands::cmd_qos_shaping(&client, output).await,
                QosCommand::Pipes => commands::cmd_qos_pipes(&client, output).await,
                QosCommand::Queues => commands::cmd_qos_queues(&client, output).await,
                QosCommand::Classifiers => commands::cmd_qos_classifiers(&client, output).await,
                QosCommand::AddPipe { json } => {
                    commands::cmd_qos_add_pipe(&client, &json, output).await
                }
                QosCommand::DeletePipe { id } => commands::cmd_qos_delete_pipe(&client, &id).await,
                QosCommand::AddQueue { json } => {
                    commands::cmd_qos_add_queue(&client, &json, output).await
                }
                QosCommand::DeleteQueue { id } => {
                    commands::cmd_qos_delete_queue(&client, &id).await
                }
                QosCommand::AddClassifier { json } => {
                    commands::cmd_qos_add_classifier(&client, &json, output).await
                }
                QosCommand::DeleteClassifier { id } => {
                    commands::cmd_qos_delete_classifier(&client, &id).await
                }
            }
        }

        Some(Command::Nat(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                NatCommand::Status => commands::cmd_nat_status(&client, output).await,
                NatCommand::Rules => commands::cmd_nat_rules(&client, output).await,
                NatCommand::Nptv6(sub) => match sub {
                    NptV6Command::List => commands::cmd_nat_nptv6_list(&client, output).await,
                    NptV6Command::Create {
                        id,
                        internal_prefix,
                        external_prefix,
                        prefix_len,
                    } => {
                        commands::cmd_nat_nptv6_create(
                            &client,
                            &id,
                            &internal_prefix,
                            &external_prefix,
                            prefix_len,
                            output,
                        )
                        .await
                    }
                    NptV6Command::Delete { id } => {
                        commands::cmd_nat_nptv6_delete(&client, &id).await
                    }
                },
            }
        }

        Some(Command::Mitre(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                MitreCommand::Coverage => commands::cmd_mitre_coverage(&client, output).await,
            }
        }

        Some(Command::Capture(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                CaptureCommand::Start {
                    filter,
                    duration,
                    snap_length,
                    interface,
                } => {
                    commands::cmd_capture_start(
                        &client,
                        &filter,
                        &duration,
                        snap_length,
                        interface.as_deref(),
                        output,
                    )
                    .await
                }
                CaptureCommand::Stop { id } => {
                    commands::cmd_capture_stop(&client, &id, output).await
                }
                CaptureCommand::List => commands::cmd_capture_list(&client, output).await,
            }
        }

        Some(Command::Responses(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                ResponsesCommand::List => commands::cmd_responses_list(&client, output).await,
                ResponsesCommand::Create {
                    action,
                    target,
                    ttl,
                    rate_pps,
                } => {
                    commands::cmd_responses_create(
                        &client, &action, &target, &ttl, rate_pps, output,
                    )
                    .await
                }
                ResponsesCommand::Revoke { id } => {
                    commands::cmd_responses_revoke(&client, &id, output).await
                }
            }
        }

        Some(Command::Fingerprints(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                FingerprintsCommand::Summary => {
                    commands::cmd_fingerprints_summary(&client, output).await
                }
            }
        }

        Some(Command::Processes(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                ProcessesCommand::List { limit } => {
                    commands::cmd_processes_list(&client, limit, output).await
                }
                ProcessesCommand::Show { pid } => {
                    commands::cmd_processes_show(&client, pid, output).await
                }
            }
        }

        Some(Command::Zones(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                ZonesCommand::Status => commands::cmd_zones_status(&client, output).await,
                ZonesCommand::List => commands::cmd_zones_list(&client, output).await,
                ZonesCommand::Add { json } => commands::cmd_zones_add(&client, &json, output).await,
                ZonesCommand::Delete { id } => commands::cmd_zones_delete(&client, &id).await,
                ZonesCommand::Policies => commands::cmd_zones_policies(&client, output).await,
                ZonesCommand::AddPolicy { json } => {
                    commands::cmd_zones_add_policy(&client, &json, output).await
                }
                ZonesCommand::DeletePolicy { id } => {
                    commands::cmd_zones_delete_policy(&client, &id).await
                }
            }
        }

        Some(Command::Routing(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                RoutingCommand::Status => commands::cmd_routing_status(&client, output).await,
                RoutingCommand::Gateways => commands::cmd_routing_gateways(&client, output).await,
                RoutingCommand::AddGateway { json } => {
                    commands::cmd_routing_add_gateway(&client, &json, output).await
                }
                RoutingCommand::DeleteGateway { id } => {
                    commands::cmd_routing_delete_gateway(&client, &id).await
                }
                RoutingCommand::Routes => commands::cmd_routing_routes(&client, output).await,
                RoutingCommand::Policies => commands::cmd_routing_policies(&client, output).await,
            }
        }

        Some(Command::Ids(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                IdsCommand::Status => commands::cmd_ids_status(&client, output).await,
                IdsCommand::Rules => commands::cmd_ids_rules(&client, output).await,
                IdsCommand::Suricata { refusals } => {
                    commands::cmd_ids_suricata(&client, refusals, output).await
                }
                IdsCommand::SuricataCheck {
                    file,
                    address_vars,
                    port_vars,
                    refusals,
                } => commands::cmd_ids_suricata_check(
                    &file,
                    &address_vars,
                    &port_vars,
                    refusals,
                    output,
                ),
            }
        }

        Some(Command::Geoip(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                GeoipCommand::Status => commands::cmd_geoip_status(&client, output).await,
                GeoipCommand::Lookup { ip } => {
                    commands::cmd_geoip_lookup(&client, &ip, output).await
                }
            }
        }

        Some(Command::Ebpf(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                EbpfCommand::HostCheck => commands::cmd_ebpf_host_check(output),
                EbpfCommand::Status => commands::cmd_ebpf_status(&client, output).await,
                EbpfCommand::Uprobes => commands::cmd_ebpf_uprobes(&client, output).await,
                EbpfCommand::Drops => commands::cmd_ebpf_drops(&client, output).await,
                EbpfCommand::RawSockets => commands::cmd_ebpf_raw_sockets(&client, output).await,
                EbpfCommand::HiddenPorts => commands::cmd_ebpf_hidden_ports(&client, output).await,
                EbpfCommand::HiddenProcesses => {
                    commands::cmd_ebpf_hidden_processes(&client, output).await
                }
                EbpfCommand::ForeignPrograms => {
                    commands::cmd_ebpf_foreign_programs(&client, output).await
                }
                EbpfCommand::KernelFeatures => {
                    commands::cmd_ebpf_kernel_features(&client, output).await
                }
                EbpfCommand::Coverage => commands::cmd_ebpf_coverage(&client, output).await,
                EbpfCommand::Guests => commands::cmd_ebpf_guests(&client, output).await,
            }
        }

        Some(Command::Config(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                ConfigCommand::Show => commands::cmd_config_show(&client).await,
                ConfigCommand::Set { section, file } => {
                    commands::cmd_config_set(&client, &section, file.as_deref(), output).await
                }
                ConfigCommand::Check { section, file } => {
                    commands::cmd_config_check(&client, &section, file.as_deref(), output).await
                }
                ConfigCommand::Schema { section } => {
                    commands::cmd_config_schema(&client, &section).await
                }
                ConfigCommand::Reload => commands::cmd_config_reload(&client, output).await,
                ConfigCommand::Overlay { action } => match action {
                    OverlayCommand::List { section } => {
                        commands::cmd_config_overlay_list(&client, section.as_deref(), output).await
                    }
                    OverlayCommand::Drop { section, id, all } => {
                        commands::cmd_config_overlay_drop(
                            &client,
                            section.as_deref(),
                            id.as_deref(),
                            all,
                            output,
                        )
                        .await
                    }
                },
            }
        }

        Some(Command::Dlp(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                DlpCommand::Status => commands::cmd_dlp_status(&client, output).await,
                DlpCommand::Patterns => commands::cmd_dlp_patterns(&client, output).await,
                DlpCommand::Scope => commands::cmd_dlp_scope(&client, output).await,
            }
        }

        Some(Command::Exposure(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                ExposureCommand::Listeners => {
                    commands::cmd_exposure_listeners(&client, output).await
                }
            }
        }

        Some(Command::Surface(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                None => commands::cmd_surface(&client, output).await,
                Some(SurfaceCommand::Packages) => {
                    commands::cmd_surface_packages(&client, output).await
                }
                Some(SurfaceCommand::Loaded) => commands::cmd_surface_loaded(&client, output).await,
                Some(SurfaceCommand::Listening) => {
                    commands::cmd_surface_listening(&client, output).await
                }
                Some(SurfaceCommand::Sbom { pid, format }) => {
                    commands::cmd_surface_sbom(&client, pid, format).await
                }
            }
        }

        Some(Command::HostRules(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                HostRulesCommand::List => commands::cmd_host_rules_list(&client, output).await,
                HostRulesCommand::Intents => {
                    commands::cmd_host_rules_intents(&client, output).await
                }
                HostRulesCommand::MassEncryption => {
                    commands::cmd_host_rules_mass_encryption(&client, output).await
                }
                HostRulesCommand::WriteRefusal => {
                    commands::cmd_host_rules_write_refusal(&client, output).await
                }
                HostRulesCommand::Refusals => {
                    commands::cmd_host_rules_refusals(&client, output).await
                }
            }
        }

        Some(Command::Tls(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                TlsCommand::Status => commands::cmd_tls_status(&client, output).await,
                TlsCommand::Handshakes { limit } => {
                    commands::cmd_tls_handshakes(&client, output, limit).await
                }
                TlsCommand::Posture => commands::cmd_tls_posture(&client, output).await,
                TlsCommand::Links => commands::cmd_tls_links(&client, output).await,
            }
        }

        Some(Command::Aliases(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                AliasesCommand::Status => commands::cmd_aliases_status(&client, output).await,
                AliasesCommand::SetContent { id, json } => {
                    commands::cmd_aliases_set_content(&client, &id, &json, output).await
                }
            }
        }

        Some(Command::Attestation(args)) => {
            let client = ApiClient::new(&args.conn.host, args.conn.port, cli.token);
            match args.command {
                AttestationCommand::Quote {
                    nonce,
                    ima_from,
                    out,
                } => {
                    commands::cmd_attestation_quote(
                        &client,
                        nonce.as_deref(),
                        ima_from,
                        out.as_deref(),
                        output,
                    )
                    .await
                }
                AttestationCommand::Enrolment => {
                    commands::cmd_attestation_enrolment(&client, output).await
                }
                AttestationCommand::ActivateCredential {
                    credential_blob,
                    encrypted_secret,
                } => {
                    commands::cmd_attestation_activate_credential(
                        &client,
                        &credential_blob,
                        &encrypted_secret,
                        output,
                    )
                    .await
                }
            }
        }

        // No subcommand: the caller starts its own daemon.
        None => return Ok(Some(cli)),
    };
    ran.map(|()| None)
}
