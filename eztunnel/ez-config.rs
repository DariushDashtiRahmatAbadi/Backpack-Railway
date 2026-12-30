//! Backpack-Railway: turns an EZTunnel pairing code (ezt1-...) into this server's configuration
//! file, the step the interactive manager does. Usage: ez-config <output.json>, code in $EZTUNNEL_CODE.
use anyhow::{Context, Result, bail, ensure};
use eztunnel::manager::pairing;
use eztunnel::manager::plan::{Carry, Direction, Side};

fn main() -> Result<()> {
    let out = std::env::args().nth(1).context("usage: ez-config <output.json>")?;
    let code = std::env::var("EZTUNNEL_CODE").context("EZTUNNEL_CODE is not set")?;
    let decoded = pairing::decode(&code)?;
    let (mut plan, missing) = pairing::to_plan(&decoded)?;
    ensure!(plan.side == Side::Foreign, "make the code on the Iran server: this container is the Foreign side");
    ensure!(plan.direction == Direction::Reverse, "only Reverse tunnels work here (the container dials the Iran server)");
    ensure!(plan.raw.is_none() && plan.tun.is_none(), "raw and TUN tunnels need network privileges a container does not have");
    ensure!(!missing.port && !missing.ports && !missing.carry, "the code is incomplete; make a new one on the Iran server");
    match plan.carry {
        Carry::Ports => {}
        // the manager does the same: a SOCKS5 proxy may reach any address from the Foreign side
        Carry::Socks => plan.allowed = vec!["*".into()],
        _ => bail!("TUN tunnels do not work in a container"),
    }
    let config = plan.to_json()?;
    for ignored in pairing::ignored_values(&decoded) {
        println!("warning: this version does not know {ignored}; it is not used");
    }
    // the file holds the tunnel key
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&out)?;
    std::io::Write::write_all(&mut file, &serde_json::to_vec_pretty(&config)?)?;
    println!("Foreign side of a reverse tunnel over {:?} is configured.", plan.transport);
    Ok(())
}
