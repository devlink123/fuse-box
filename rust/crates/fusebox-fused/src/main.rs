use std::path::PathBuf;
use std::process::ExitCode;

use fusebox_fused::flags::{self, FlagError, Options};
use fusebox_fused::fs::{self, MountOptions};
use fusebox_fused::{log, Controller, ControllerConfig};
use tokio::signal::unix::{signal, SignalKind};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match Options::parse(&args, |k| std::env::var(k).ok()) {
        Ok(o) => o,
        Err(FlagError::Help) => {
            eprint!("{}", flags::usage());
            return ExitCode::SUCCESS;
        }
        Err(FlagError::Invalid(msg)) => {
            eprintln!("{msg}");
            eprint!("{}", flags::usage());
            return ExitCode::from(2);
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            log!("start runtime: {e}");
            return ExitCode::from(1);
        }
    };
    let code = rt.block_on(run(opts));
    rt.shutdown_timeout(std::time::Duration::from_secs(1));
    code
}

async fn run(opts: Options) -> ExitCode {
    let ctrl = Controller::new(ControllerConfig {
        server_url: opts.server.clone(),
        auth_token: opts.token.clone(),
        session_id: opts.session.clone(),
        workspace_mount: opts.mount.clone(),
        control_sock: Some(PathBuf::from(&opts.control_sock)).filter(|p| !p.as_os_str().is_empty()),
        vproc_dir: Some(PathBuf::from(&opts.vproc_dir)).filter(|p| !p.as_os_str().is_empty()),
        simulated_rtt: opts.simulated_rtt,
        ..Default::default()
    });
    if let Err(e) = ctrl.connect().await {
        log!("connect to host agent {} failed: {e}", opts.server);
        return ExitCode::from(1);
    }

    for spec in &opts.forward {
        let (local, remote) = match flags::parse_port_spec(spec) {
            Ok(p) => p,
            Err(e) => {
                log!("invalid --forward {spec:?}: {e}");
                ctrl.close().await;
                return ExitCode::from(1);
            }
        };
        match ctrl
            .port_forwarder()
            .bind(&format!("127.0.0.1:{local}"), "127.0.0.1", remote)
            .await
        {
            Ok(addr) => log!("forwarding local {addr} -> host 127.0.0.1:{remote}"),
            Err(e) => {
                log!("port forward {spec} failed: {e}");
                ctrl.close().await;
                return ExitCode::from(1);
            }
        }
    }

    let mount_opts = MountOptions {
        allow_other: opts.allow_other,
        debug: opts.debug_fuse,
    };
    let session = match fs::mount(
        opts.mount.as_ref(),
        ctrl.clone(),
        tokio::runtime::Handle::current(),
        &mount_opts,
    ) {
        Ok(s) => s,
        Err(e) => {
            log!("mount FUSE on {} failed: {e}", opts.mount);
            ctrl.close().await;
            return ExitCode::from(1);
        }
    };
    log!(
        "fusebox-fused mounted {} (session={}, control_sock={})",
        opts.mount,
        ctrl.session_id(),
        opts.control_sock
    );

    let (Ok(mut sigint), Ok(mut sigterm)) = (
        signal(SignalKind::interrupt()),
        signal(SignalKind::terminate()),
    ) else {
        log!("install signal handlers failed");
        drop(session);
        ctrl.close().await;
        return ExitCode::from(1);
    };
    tokio::select! {
        _ = sigint.recv() => {}
        _ = sigterm.recv() => {}
    }
    log!("unmounting {}...", opts.mount);
    // Unmounting blocks until the kernel releases the mount; keep it off the async workers.
    let _ = tokio::task::spawn_blocking(move || drop(session)).await;
    ctrl.close().await;
    ExitCode::SUCCESS
}
