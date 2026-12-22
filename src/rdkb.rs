//! Enforcement on RDK-B, which has no `Device.Hosts.AccessControl.`: the
//! rows of its own parental control, `ManagedDevices.Device.{i}`, which
//! its firewall turns into rules. Each row blocks one device, at all
//! hours or during one stretch of a day on the days it names.
//!
//! As with the TR-181 table, the app holds no state: its rows are the
//! ones whose `Description` starts with its prefix, and a row for a
//! changed rule has a different description, so it is replaced.

use crate::enforce::{alias, Outcome};
use crate::policy::{allowed, Device, Rule};

pub const MANAGED: &str = "Device.X_Comcast_com_ParentalControl.ManagedDevices.";
const TABLE: &str = "Device.X_Comcast_com_ParentalControl.ManagedDevices.Device.";
const OWN: &str = "cpec-pc-";

/// Whether the gateway has the table.
pub fn available(gateway: &mut usp::client::Client) -> bool {
    gateway
        .get(&[&format!("{MANAGED}Enable")])
        .map(|found| {
            found
                .iter()
                .flat_map(|f| &f.params)
                .any(|(p, _)| p.ends_with("ManagedDevices.Enable"))
        })
        .unwrap_or(false)
}

/// A row's description and parameters.
type Row = (String, Vec<(&'static str, String)>);

/// The rows a device needs.
fn rows(device: &Device) -> Vec<Row> {
    let base = |n: usize, always: bool| {
        (
            format!("{}-{n}", alias(device)),
            vec![
                ("Type", "Block".to_string()),
                ("MACAddress", device.mac.clone()),
                ("AlwaysBlock", always.to_string()),
            ],
        )
    };
    match &device.rule {
        Rule::Always => vec![base(1, true)],
        // The free stretches of the free stretches: the blocked ones, cut
        // at midnight, as a row covers one stretch of a day.
        Rule::During(blocked) => allowed(&allowed(blocked))
            .iter()
            .enumerate()
            .map(|(i, w)| {
                let end = u32::from(w.start) + u32::from(w.minutes);
                let end = if end >= 1440 {
                    "23:59".to_string()
                } else {
                    format!("{:02}:{:02}", end / 60, end % 60)
                };
                let (description, mut p) = base(i + 1, false);
                p.push(("StartTime", w.start_time()));
                p.push(("EndTime", end));
                // PandM takes only three letters a day.
                let names = w.day_names();
                let days: Vec<&str> = names.split(',').map(|d| &d[..3]).collect();
                p.push(("BlockDays", days.join(",")));
                (description, p)
            })
            .collect(),
    }
}

/// Makes the gateway's rows match `devices`. With none, removes the app's.
pub fn reconcile(gateway: &mut usp::client::Client, devices: &[Device]) -> Outcome {
    let mut out = Outcome::default();
    let found = match gateway.get(&[&format!("{TABLE}*.Description")]) {
        Ok(f) => f,
        Err(e) => {
            out.errors.push(format!("reading {TABLE}: {e}"));
            return out;
        }
    };
    let present: Vec<(String, String)> = found
        .iter()
        .flat_map(|f| &f.params)
        .filter_map(|(p, v)| Some((p.strip_suffix("Description")?.to_string(), v.clone())))
        .filter(|(_, d)| d.starts_with(OWN))
        .collect();
    let wanted: Vec<(&Device, Vec<Row>)> = devices.iter().map(|d| (d, rows(d))).collect();
    let is_wanted = |d: &str| wanted.iter().any(|(_, r)| r.iter().any(|(w, _)| w == d));

    let stale: Vec<&str> = present
        .iter()
        .filter(|(_, d)| !is_wanted(d))
        .map(|(p, _)| p.as_str())
        .collect();
    if !stale.is_empty() {
        match gateway.delete(&stale) {
            Ok(_) => out.removed = stale.len(),
            Err(e) => out
                .errors
                .push(format!("removing {} rows: {e}", stale.len())),
        }
    }

    if !devices.is_empty() {
        // The firewall applies the rows only with the table enabled.
        // AllowAll false would block every device but the rows marked
        // Allow; true leaves every device online but the rows marked Block.
        let on: &[(&str, &str)] = &[("Enable", "true"), ("AllowAll", "true")];
        if let Err(e) = gateway.set_all(&[(MANAGED, on)]) {
            out.errors.push(format!("enabling {MANAGED}: {e}"));
        }
    }

    let mut added_devices = 0;
    for (device, rows) in &wanted {
        let missing: Vec<&Row> = rows
            .iter()
            .filter(|(d, _)| !present.iter().any(|(_, p)| p == d))
            .collect();
        if missing.is_empty() {
            out.rules += 1;
            continue;
        }
        let params: Vec<Vec<(&str, &str)>> = missing
            .iter()
            .map(|(d, p)| {
                let mut v: Vec<(&str, &str)> = vec![("Description", d.as_str())];
                v.extend(p.iter().map(|(k, x)| (*k, x.as_str())));
                v
            })
            .collect();
        let add: Vec<(&str, &[(&str, &str)])> =
            params.iter().map(|p| (TABLE, p.as_slice())).collect();
        match gateway.add_all(&add) {
            Ok(_) => {
                out.rules += 1;
                added_devices += 1;
            }
            Err(e) => out.errors.push(format!("{}: {e}", device.mac)),
        }
    }
    out.added = added_devices;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Window;

    fn get<'a>(row: &'a [(&'static str, String)], k: &str) -> &'a str {
        row.iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| v.as_str())
            .unwrap()
    }

    #[test]
    fn a_device_blocked_always_is_one_row() {
        let d = Device {
            mac: "02:00:00:00:00:0A".into(),
            rule: Rule::Always,
        };
        let r = rows(&d);
        assert_eq!(r.len(), 1);
        assert_eq!(get(&r[0].1, "AlwaysBlock"), "true");
        assert_eq!(get(&r[0].1, "Type"), "Block");
        assert!(r[0].0.starts_with(OWN));
    }

    #[test]
    fn a_window_past_midnight_is_two_rows_with_three_letter_days() {
        let d = Device {
            mac: "02:00:00:00:00:0B".into(),
            rule: Rule::During(vec![Window {
                days: [true, true, false, false, false, false, false],
                start: 23 * 60,
                minutes: 120,
            }]),
        };
        let r = rows(&d);
        let got: Vec<(&str, &str, &str)> = r
            .iter()
            .map(|(_, p)| (get(p, "BlockDays"), get(p, "StartTime"), get(p, "EndTime")))
            .collect();
        assert_eq!(
            got,
            [("Mon,Tue", "23:00", "23:59"), ("Tue,Wed", "00:00", "01:00")]
        );
        assert!(r.iter().all(|(_, p)| get(p, "AlwaysBlock") == "false"));
    }
}
