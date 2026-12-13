//! tc qdisc command implementation.

use clap::{Args, Subcommand};
use nlink::{
    Error, TcHandle,
    netlink::{
        Connection, Result, Route,
        messages::TcMessage,
        tc::{
            BfifoConfig, CakeConfig, CbsConfig, ChokeConfig, ClsactConfig, CodelConfig,
            DrrConfig, EtfConfig, EtsConfig, FqCodelConfig, FqConfig, FqPieConfig,
            GredConfig, GredVqConfig,
            HfscConfig, HhfConfig, HtbQdiscConfig, IngressConfig, MqConfig, MqprioConfig,
            MultiqConfig, NetemConfig, PfifoConfig, PfifoFastConfig, PfifoHeadDropConfig, PieConfig, PlugConfig,
            PrioConfig, QdiscConfig, QfqConfig, RedConfig, SfbConfig, SfqConfig, SkbprioConfig,
            TaprioConfig, TbfConfig,
        },
    },
    output::{OutputFormat, OutputOptions, print_all},
};
// Retired by the kernel in Linux 6.8 (#347); still dispatchable for older kernels.
#[allow(deprecated)]
use nlink::netlink::tc::{AtmConfig, DsmarkConfig};

#[derive(Args)]
pub struct QdiscCmd {
    #[command(subcommand)]
    action: Option<QdiscAction>,
}

#[derive(Subcommand)]
enum QdiscAction {
    /// Show qdiscs.
    Show {
        /// Device name (use "dev NAME" or just "NAME").
        #[arg(value_name = "DEV")]
        dev: Option<String>,

        /// Show invisible qdiscs.
        #[arg(long)]
        invisible: bool,
    },

    /// List qdiscs (alias for show).
    #[command(visible_alias = "ls")]
    List {
        /// Device name.
        #[arg(value_name = "DEV")]
        dev: Option<String>,
    },

    /// Add a qdisc.
    Add {
        /// Device name.
        #[arg(value_name = "DEV")]
        dev: String,

        /// Parent handle (root, ingress, or handle).
        #[arg(long, default_value = "root")]
        parent: String,

        /// Handle for this qdisc.
        #[arg(long)]
        handle: Option<String>,

        /// Qdisc type (htb, fq_codel, prio, tbf, etc.).
        #[arg(name = "TYPE")]
        kind: String,

        /// Type-specific parameters.
        #[arg(trailing_var_arg = true)]
        params: Vec<String>,
    },

    /// Delete a qdisc.
    Del {
        /// Device name.
        dev: String,

        /// Parent handle.
        #[arg(long, default_value = "root")]
        parent: String,

        /// Handle to delete.
        #[arg(long)]
        handle: Option<String>,
    },

    /// Replace a qdisc.
    Replace {
        /// Device name.
        dev: String,

        /// Parent handle.
        #[arg(long, default_value = "root")]
        parent: String,

        /// Handle for this qdisc.
        #[arg(long)]
        handle: Option<String>,

        /// Qdisc type.
        #[arg(name = "TYPE")]
        kind: String,

        /// Type-specific parameters.
        #[arg(trailing_var_arg = true)]
        params: Vec<String>,
    },

    /// Change a qdisc.
    Change {
        /// Device name.
        dev: String,

        /// Parent handle.
        #[arg(long, default_value = "root")]
        parent: String,

        /// Handle for this qdisc.
        #[arg(long)]
        handle: Option<String>,

        /// Qdisc type.
        #[arg(name = "TYPE")]
        kind: String,

        /// Type-specific parameters.
        #[arg(trailing_var_arg = true)]
        params: Vec<String>,
    },
}

impl QdiscCmd {
    pub async fn run(
        self,
        conn: &Connection<Route>,
        format: OutputFormat,
        opts: &OutputOptions,
    ) -> Result<()> {
        match self.action.unwrap_or(QdiscAction::Show {
            dev: None,
            invisible: false,
        }) {
            QdiscAction::Show { dev, invisible } => {
                Self::show(conn, dev.as_deref(), invisible, format, opts).await
            }
            QdiscAction::List { dev } => {
                Self::show(conn, dev.as_deref(), false, format, opts).await
            }
            QdiscAction::Add {
                dev,
                parent,
                handle,
                kind,
                params,
            } => Self::add(conn, &dev, &parent, handle.as_deref(), &kind, &params).await,
            QdiscAction::Del {
                dev,
                parent,
                handle,
            } => Self::del(conn, &dev, &parent, handle.as_deref()).await,
            QdiscAction::Replace {
                dev,
                parent,
                handle,
                kind,
                params,
            } => Self::replace(conn, &dev, &parent, handle.as_deref(), &kind, &params).await,
            QdiscAction::Change {
                dev,
                parent,
                handle,
                kind,
                params,
            } => Self::change(conn, &dev, &parent, handle.as_deref(), &kind, &params).await,
        }
    }

    async fn show(
        conn: &Connection<Route>,
        dev: Option<&str>,
        invisible: bool,
        format: OutputFormat,
        opts: &OutputOptions,
    ) -> Result<()> {
        // Get interface index if filtering. Resolve over netlink
        // (RTM_GETLINK in the connection's netns) rather than the sysfs
        // `/sys/class/net` read, which is wrong inside a foreign netns.
        let filter_index = match dev {
            Some(d) => Some(
                conn.get_link_by_name(d)
                    .await?
                    .ok_or_else(|| {
                        nlink::netlink::Error::invalid_message(format!("device not found: {d}"))
                    })?
                    .ifindex(),
            ),
            None => None,
        };

        // Fetch all qdiscs. `--invisible` sets TCA_DUMP_INVISIBLE so the
        // kernel also returns auto-created default qdiscs it normally hides.
        let all_qdiscs: Vec<TcMessage> = conn.get_qdiscs_full(invisible).await?;

        // Filter by device if specified
        let qdiscs: Vec<_> = all_qdiscs
            .into_iter()
            .filter(|q| {
                if let Some(idx) = filter_index {
                    q.ifindex() == idx
                } else {
                    true
                }
            })
            .collect();

        print_all(&qdiscs, format, opts)?;

        Ok(())
    }

    async fn add(
        conn: &Connection<Route>,
        dev: &str,
        parent: &str,
        handle: Option<&str>,
        kind: &str,
        params: &[String],
    ) -> Result<()> {
        dispatch_qdisc(conn, dev, parent, handle, kind, params, QdiscVerb::Add).await
    }

    async fn del(
        conn: &Connection<Route>,
        dev: &str,
        parent: &str,
        handle: Option<&str>,
    ) -> Result<()> {
        let (p, h) = parse_qdisc_handles(parent, handle)?;
        conn.del_qdisc_full(dev, p, h).await
    }

    async fn replace(
        conn: &Connection<Route>,
        dev: &str,
        parent: &str,
        handle: Option<&str>,
        kind: &str,
        params: &[String],
    ) -> Result<()> {
        dispatch_qdisc(conn, dev, parent, handle, kind, params, QdiscVerb::Replace).await
    }

    async fn change(
        conn: &Connection<Route>,
        dev: &str,
        parent: &str,
        handle: Option<&str>,
        kind: &str,
        params: &[String],
    ) -> Result<()> {
        dispatch_qdisc(conn, dev, parent, handle, kind, params, QdiscVerb::Change).await
    }
}

/// Verb tag for `try_typed_qdisc` — picks add/replace/change at the
/// `Connection::*_qdisc_full` callsite without duplicating the
/// per-kind dispatch in three places.
#[derive(Clone, Copy)]
enum QdiscVerb {
    Add,
    Replace,
    Change,
}

/// Parse the CLI's `parent` (always present) and `handle` (optional)
/// strings into typed `TcHandle` values. Returns Err on parse
/// failure so callers can fall back to the legacy string-args path.
fn parse_qdisc_handles(parent: &str, handle: Option<&str>) -> Result<(TcHandle, Option<TcHandle>)> {
    let parent = parent
        .parse::<TcHandle>()
        .map_err(|e| Error::invalid_message(format!("invalid parent `{parent}`: {e}")))?;
    let handle = handle
        .map(|s| {
            s.parse::<TcHandle>()
                .map_err(|e| Error::invalid_message(format!("invalid handle `{s}`: {e}")))
        })
        .transpose()?;
    Ok((parent, handle))
}

/// Typed dispatch path for every qdisc kind nlink models. Unknown
/// kinds error cleanly with a recognised-kinds list — there's no
/// silent fallback to a looser legacy parser anymore.
async fn dispatch_qdisc(
    conn: &Connection<Route>,
    dev: &str,
    parent: &str,
    handle: Option<&str>,
    kind: &str,
    params: &[String],
    verb: QdiscVerb,
) -> Result<()> {
    let (parent, handle) = parse_qdisc_handles(parent, handle)?;
    let refs: Vec<&str> = params.iter().map(String::as_str).collect();

    macro_rules! dispatch {
        ($Cfg:ident) => {{
            // Bind through the ParseParams trait so the dispatcher's
            // contract is type-checked, not just convention.
            let cfg = <$Cfg as nlink::ParseParams>::parse_params(&refs)?;
            // `ingress` and `clsact` live at their hook, not at the
            // default `--parent root`, which the kernel refuses for them;
            // tc(8) takes `tc qdisc add dev X clsact` the same way.
            let parent = match nlink::netlink::tc::QdiscConfig::fixed_parent(&cfg) {
                Some(fixed) if parent.is_root() => fixed,
                _ => parent,
            };
            run_typed_qdisc(conn, dev, parent, handle, cfg, verb).await
        }};
    }
    match kind {
        "htb" => dispatch!(HtbQdiscConfig),
        "netem" => dispatch!(NetemConfig),
        "cake" => dispatch!(CakeConfig),
        "tbf" => dispatch!(TbfConfig),
        "sfq" => dispatch!(SfqConfig),
        "prio" => dispatch!(PrioConfig),
        "fq_codel" => dispatch!(FqCodelConfig),
        "fq" => dispatch!(FqConfig),
        "codel" => dispatch!(CodelConfig),
        "fq_pie" => dispatch!(FqPieConfig),
        "pfifo" => dispatch!(PfifoConfig),
        "pfifo_head_drop" => dispatch!(PfifoHeadDropConfig),
        "bfifo" => dispatch!(BfifoConfig),
        "red" => dispatch!(RedConfig),
        "pie" => dispatch!(PieConfig),
        "hfsc" => dispatch!(HfscConfig),
        "drr" => dispatch!(DrrConfig),
        "qfq" => dispatch!(QfqConfig),
        "ingress" => dispatch!(IngressConfig),
        "clsact" => dispatch!(ClsactConfig),
        "plug" => dispatch!(PlugConfig),
        "mqprio" => dispatch!(MqprioConfig),
        "mq" => dispatch!(MqConfig),
        "ets" => dispatch!(EtsConfig),
        "etf" => dispatch!(EtfConfig),
        "taprio" => dispatch!(TaprioConfig),
        "cbs" => dispatch!(CbsConfig),
        "skbprio" => dispatch!(SkbprioConfig),
        "sfb" => dispatch!(SfbConfig),
        "multiq" => dispatch!(MultiqConfig),
        "hhf" => dispatch!(HhfConfig),
        // Retired by the kernel in 6.8 (#347); still offered for older kernels.
        #[allow(deprecated)]
        "dsmark" => dispatch!(DsmarkConfig),
        "choke" => dispatch!(ChokeConfig),
        "pfifo_fast" => dispatch!(PfifoFastConfig),
        // tc's two gred lines: the setup, and one virtual queue's
        // parameters, which is a change to the qdisc the setup made.
        "gred"
            if !refs.contains(&"setup")
                && refs.iter().any(|w| {
                    matches!(*w, "vq" | "DP" | "min" | "max" | "avpkt" | "burst" | "bandwidth" | "probability" | "prio")
                }) =>
        {
            dispatch!(GredVqConfig)
        }
        "gred" => dispatch!(GredConfig),
        #[allow(deprecated)]
        "atm" => dispatch!(AtmConfig),
        other => Err(Error::invalid_message(format!(
            "tc qdisc: unknown kind `{other}` (recognised: htb, netem, cake, tbf, sfq, prio, fq_codel, fq, codel, fq_pie, pfifo, pfifo_head_drop, bfifo, red, pie, hfsc, drr, qfq, ingress, clsact, plug, mqprio, mq, ets, etf, taprio, cbs, skbprio, sfb, multiq, hhf, dsmark, choke, pfifo_fast, gred, atm)"
        ))),
    }
}

async fn run_typed_qdisc<C: QdiscConfig>(
    conn: &Connection<Route>,
    dev: &str,
    parent: TcHandle,
    handle: Option<TcHandle>,
    cfg: C,
    verb: QdiscVerb,
) -> Result<()> {
    match verb {
        QdiscVerb::Add => conn.add_qdisc_full(dev, parent, handle, cfg).await,
        QdiscVerb::Replace => conn.replace_qdisc_full(dev, parent, handle, cfg).await,
        QdiscVerb::Change => conn.change_qdisc_full(dev, parent, handle, cfg).await,
    }
}
