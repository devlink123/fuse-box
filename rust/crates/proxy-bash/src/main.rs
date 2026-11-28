use proxy_bash::{Env, Runner};

fn main() {
    let mut argv = std::env::args_os().map(|a| a.to_string_lossy().into_owned());
    let argv0 = argv.next().unwrap_or_else(|| "proxy-bash".into());
    let args: Vec<String> = argv.collect();
    let env: Env = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let code = Runner::from_env(&env).run_entrypoint(&argv0, &args, &cwd, &env);
    std::process::exit(code);
}
