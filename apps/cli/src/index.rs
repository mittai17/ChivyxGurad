use std::{io::Write, path::Path};

use anyhow::{Result, bail, ensure};
use chivyxgurad_evidence::packet::read_bounded_file;
use chivyxgurad_stellar::{
    StellarClient, StellarNetwork,
    event_index::{EventPage, EventStart},
};
use serde_json::{Value, json};

pub(super) fn page(
    network: StellarNetwork,
    target: &str,
    initial: Option<u32>,
    previous: Option<&Path>,
    out: &Path,
) -> Result<Value> {
    ensure!(!out.try_exists()?, "choose a new event page path");
    let client = StellarClient::new(network);
    let prior: Option<EventPage> = previous
        .map(|path| -> Result<_> {
            let bytes = read_bounded_file(path, 2 * 1024 * 1024)?;
            Ok(serde_json::from_slice(&bytes)?)
        })
        .transpose()?;
    let start = match (initial, prior.as_ref()) {
        (Some(n), None) => EventStart::Ledger(n),
        (None, Some(previous)) => {
            ensure!(
                previous.network == network
                    && previous.contract_id == target
                    && previous.rpc_url == client.config().rpc_url,
                "event cursor scope does not match this request"
            );
            EventStart::Cursor(&previous.cursor)
        }
        _ => bail!("supply exactly one of --start-ledger or --previous"),
    };
    let page = client.index_event_page(target, start)?;
    let parent = out
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(&serde_json::to_vec(&page)?)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(out)?;
    Ok(json!({
        "page":out,"network":network,"target":page.contract_id,"cursor":page.cursor,
        "events":page.events.len(),"latest_ledger":page.latest_ledger,
        "ledger_verified":false,
    }))
}
