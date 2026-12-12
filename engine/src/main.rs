fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(network_proxy::entry(None) as u8)
}
