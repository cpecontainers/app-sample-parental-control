//! Turning a policy into rows of the gateway's own access control table,
//! `Device.Hosts.AccessControl.` in TR-181, and keeping the two in step.
//!
//! The app holds no state. What it has done is read back from the
//! gateway each time, from rows it marks as its own by their alias, so a
//! restart or a crash halfway picks up where the table actually is.
//! Rows it did not make are never touched.

use crate::policy::{allowed, Device, Rule};

pub const TABLE: &str = "Device.Hosts.AccessControl.";
/// Where TR-181 2.17 and later keep schedules, named from an access
/// control row by its `ScheduleRef`. Earlier, each row had its own
/// `Schedule.{i}.` table.
pub const SCHEDULES: &str = "Device.Schedules.Schedule.";
/// Every row this app makes has an alias starting with this.
const OWN: &str = "cpec-pc-";

/// The gateway's table, as much of it as enforcement needs. The USP
/// client is one; the tests have another.
///
/// Writes go in batches: a gateway applies each USP message as one change,
/// and one whose access control is its firewall may rebuild the firewall
/// for each (seconds, on the iopsys stack), so a message for each row
/// would make a household's rules slow to apply.
pub trait Table {
    /// Every row's path, alias and whether it is enabled.
    fn rows(&mut self) -> Result<Vec<(String, String, bool)>, String>;
    /// Adds rows in one message, all or none, and returns their paths.
    fn add_all(&mut self, rows: &[(&str, &[(&str, &str)])]) -> Result<Vec<String>, String>;
    /// Sets parameters of objects in one message, all or none.
    fn set_all(&mut self, objects: &[(&str, &[(&str, &str)])]) -> Result<(), String>;
    /// Deletes rows in one message.
    fn delete_all(&mut self, rows: &[&str]) -> Result<(), String>;
    /// The rows of `Device.Schedules.Schedule.` with their aliases, or
    /// `None` on a gateway that has no such table.
    fn schedules(&mut self) -> Option<Vec<(String, String)>>;
}

impl Table for usp::client::Client {
    fn rows(&mut self) -> Result<Vec<(String, String, bool)>, String> {
        let found = self
            .get(&[&format!("{TABLE}*.Alias"), &format!("{TABLE}*.Enable")])
            .map_err(|e| e.to_string())?;
        if let Some((code, message)) = found.iter().find_map(|f| f.error.clone()) {
            return Err(format!("USP error {code}: {message}"));
        }
        let params: Vec<&(String, String)> = found.iter().flat_map(|f| &f.params).collect();
        Ok(params
            .iter()
            .filter_map(|(path, alias)| {
                Some((path.strip_suffix("Alias")?.to_string(), alias.clone()))
            })
            .map(|(row, alias)| {
                let enabled = params
                    .iter()
                    .any(|(p, v)| *p == format!("{row}Enable") && (v == "true" || v == "1"));
                (row, alias, enabled)
            })
            .collect())
    }

    fn add_all(&mut self, rows: &[(&str, &[(&str, &str)])]) -> Result<Vec<String>, String> {
        usp::client::Client::add_all(self, rows).map_err(|e| e.to_string())
    }

    fn set_all(&mut self, objects: &[(&str, &[(&str, &str)])]) -> Result<(), String> {
        usp::client::Client::set_all(self, objects).map_err(|e| e.to_string())
    }

    fn delete_all(&mut self, rows: &[&str]) -> Result<(), String> {
        usp::client::Client::delete(self, rows)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn schedules(&mut self) -> Option<Vec<(String, String)>> {
        let found = self
            .get(&[
                "Device.Schedules.ScheduleNumberOfEntries",
                &format!("{SCHEDULES}*.Alias"),
            ])
            .ok()?;
        if found.iter().any(|f| f.error.is_some()) {
            return None;
        }
        Some(
            found
                .iter()
                .flat_map(|f| &f.params)
                .filter_map(|(p, v)| Some((p.strip_suffix("Alias")?.to_string(), v.clone())))
                .collect(),
        )
    }
}

/// The alias of a row's `n`th schedule in `Device.Schedules.`. The iopsys
/// stack takes only letters, digits and underscores in this alias, so the
/// row's hyphens become underscores.
fn schedule_alias(row: &str, n: usize) -> String {
    format!("{}_{n}", row.replace('-', "_"))
}

fn is_schedule_of(schedule: &str, row: &str) -> bool {
    schedule
        .rsplit_once('_')
        .is_some_and(|(owner, n)| owner == row.replace('-', "_") && n.parse::<usize>().is_ok())
}

/// The alias of the row for a device: its MAC and a hash of its rule, so
/// a changed rule is a different row and an unchanged one is left alone.
pub fn alias(device: &Device) -> String {
    let rule = match &device.rule {
        Rule::Always => "always".to_string(),
        // "allow:" marks rows written as allowed windows. Rows from before,
        // written as Deny with the blocked windows, hash differently and so
        // are replaced.
        Rule::During(windows) => windows.iter().fold("allow:".to_string(), |s, w| {
            s + &format!("{}@{}+{};", w.day_names(), w.start, w.minutes)
        }),
    };
    // FNV-1a. It only has to tell one rule from another.
    let hash = rule.bytes().fold(0x811c_9dc5_u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    });
    format!(
        "{OWN}{}-{hash:08x}",
        device.mac.replace(':', "").to_ascii_lowercase()
    )
}

#[derive(Default, Debug, PartialEq)]
pub struct Outcome {
    /// Rows of this app in the table afterwards.
    pub rules: usize,
    pub added: usize,
    pub removed: usize,
    pub errors: Vec<String>,
}

/// The rows for devices. TR-181 gives a schedule meaning only under
/// AccessPolicy Allow, where each schedule is a time the device may be
/// online: under Deny the schedule is ignored and the device is blocked at
/// all hours. So a device blocked always is a Deny row with no schedule,
/// and one blocked during windows is an Allow row whose schedule is the
/// rest of the week. Blocked windows that cover the whole week are Deny.
///
/// Every row is made disabled, the schedules of them all are added, and
/// only then are they enabled, so the gateway never acts on half a rule:
/// three messages, however many devices. Rows whose schedules or enabling
/// are refused are deleted again rather than left blocking. `shared` says
/// the gateway keeps schedules in `Device.Schedules.` (TR-181 2.17 on),
/// named by each row's `ScheduleRef`, where before they were the row's.
fn add_batch(table: &mut impl Table, devices: &[&Device], shared: bool) -> Result<(), String> {
    if devices.is_empty() {
        return Ok(());
    }
    let windows: Vec<Vec<(String, String, String)>> = devices
        .iter()
        .map(|d| match &d.rule {
            Rule::Always => Vec::new(),
            Rule::During(blocked) => allowed(blocked)
                .iter()
                .map(|w| {
                    (
                        w.day_names(),
                        w.start_time(),
                        (u32::from(w.minutes) * 60).to_string(),
                    )
                })
                .collect(),
        })
        .collect();
    let aliases: Vec<String> = devices.iter().map(|d| alias(d)).collect();
    let schedule_aliases: Vec<Vec<String>> = aliases
        .iter()
        .zip(&windows)
        .map(|(a, ws)| (1..=ws.len()).map(|n| schedule_alias(a, n)).collect())
        .collect();
    let (windows, schedule_aliases) = (&windows, &schedule_aliases);
    let schedule_rows = |tables: &[String]| -> Owned {
        windows
            .iter()
            .enumerate()
            .flat_map(|(i, ws)| {
                ws.iter()
                    .enumerate()
                    .map(move |(n, (days, start, seconds))| {
                        let mut p = vec![
                            ("Day", days.clone()),
                            ("StartTime", start.clone()),
                            ("Duration", seconds.clone()),
                            ("Enable", "true".to_string()),
                        ];
                        if shared {
                            p.insert(0, ("Alias", schedule_aliases[i][n].clone()));
                        }
                        (tables[i].clone(), p)
                    })
            })
            .collect()
    };

    // TR-181 2.17 on: the schedules first, so each row can name its own.
    let mut made_schedules: Vec<String> = Vec::new();
    let mut refs: Vec<String> = vec![String::new(); devices.len()];
    if shared {
        let tables = vec![SCHEDULES.to_string(); devices.len()];
        made_schedules = add_owned(table, &schedule_rows(&tables))?;
        let mut it = made_schedules.iter();
        for (i, ws) in windows.iter().enumerate() {
            refs[i] = it
                .by_ref()
                .take(ws.len())
                .map(|p| p.trim_end_matches('.').to_string())
                .collect::<Vec<_>>()
                .join(",");
        }
    }
    let params: Vec<Vec<(&str, &str)>> = devices
        .iter()
        .zip(&aliases)
        .zip(windows)
        .zip(&refs)
        .map(|(((d, a), w), r)| {
            let mut p = vec![
                ("Alias", a.as_str()),
                ("PhysAddress", d.mac.as_str()),
                ("AccessPolicy", if w.is_empty() { "Deny" } else { "Allow" }),
                ("Enable", "false"),
            ];
            if shared && !r.is_empty() {
                p.push(("ScheduleRef", r.as_str()));
            }
            p
        })
        .collect();
    let rows: Vec<(&str, &[(&str, &str)])> = params.iter().map(|p| (TABLE, p.as_slice())).collect();
    let made = match table.add_all(&rows) {
        Ok(m) => m,
        Err(e) => {
            if !made_schedules.is_empty() {
                let s: Vec<&str> = made_schedules.iter().map(String::as_str).collect();
                let _ = delete(table, &s);
            }
            return Err(e);
        }
    };

    let filled = (|| {
        if !shared {
            let tables: Vec<String> = made.iter().map(|r| format!("{r}Schedule.")).collect();
            add_owned(table, &schedule_rows(&tables))?;
        }
        let on: &[(&str, &str)] = &[("Enable", "true")];
        let objects: Vec<(&str, &[(&str, &str)])> = made.iter().map(|r| (r.as_str(), on)).collect();
        table.set_all(&objects)
    })();
    if filled.is_err() {
        let rows: Vec<&str> = made
            .iter()
            .chain(&made_schedules)
            .map(String::as_str)
            .collect();
        let _ = delete(table, &rows);
    }
    filled
}

/// Deletes `rows` with one message for each table. A USP Broker refuses
/// one delete across USP Services, and on the iopsys stack the access
/// control rows and the schedules are two. Access control rows go first,
/// as they name the schedules.
fn delete(table: &mut impl Table, rows: &[&str]) -> Result<(), String> {
    let (schedules, rest): (Vec<&str>, Vec<&str>) =
        rows.iter().partition(|r| r.starts_with(SCHEDULES));
    for group in [rest, schedules] {
        if !group.is_empty() {
            table.delete_all(&group)?;
        }
    }
    Ok(())
}

/// Rows to add, each a table and its parameters.
type Owned = Vec<(String, Vec<(&'static str, String)>)>;

/// Adds `rows` in one message; none is no message.
fn add_owned(table: &mut impl Table, rows: &Owned) -> Result<Vec<String>, String> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let params: Vec<Vec<(&str, &str)>> = rows
        .iter()
        .map(|(_, p)| p.iter().map(|(k, v)| (*k, v.as_str())).collect())
        .collect();
    let rows: Vec<(&str, &[(&str, &str)])> = rows
        .iter()
        .zip(&params)
        .map(|((t, _), p)| (t.as_str(), p.as_slice()))
        .collect();
    table.add_all(&rows)
}

/// Adds devices' rows in one batch, or, if the gateway refuses the batch,
/// device by device, so one it refuses does not keep the others out.
/// Returns the devices added and why each other one was not.
fn add(table: &mut impl Table, devices: &[&Device], shared: bool) -> (usize, Vec<String>) {
    match add_batch(table, devices, shared) {
        Ok(()) => (devices.len(), Vec::new()),
        Err(e) if devices.len() == 1 => (0, vec![format!("{}: {e}", devices[0].mac)]),
        Err(_) => {
            let mut added = 0;
            let mut errors = Vec::new();
            for d in devices {
                match add_batch(table, &[d], shared) {
                    Ok(()) => added += 1,
                    Err(e) => errors.push(format!("{}: {e}", d.mac)),
                }
            }
            (added, errors)
        }
    }
}

/// Makes the table's own rows match `devices`: removes the ones no longer
/// wanted or left half made, adds the ones missing. With no devices it
/// removes everything this app put there.
pub fn reconcile(table: &mut impl Table, devices: &[Device]) -> Outcome {
    let mut out = Outcome::default();
    let rows = match table.rows() {
        Ok(rows) => rows,
        Err(e) => {
            out.errors.push(format!("reading {TABLE}: {e}"));
            return out;
        }
    };
    let schedules = table.schedules();
    let shared = schedules.is_some();
    let wanted: Vec<String> = devices.iter().map(alias).collect();
    let mut present: Vec<String> = Vec::new();
    let mut stale: Vec<String> = Vec::new();
    for (row, alias, enabled) in rows
        .into_iter()
        .filter(|(_, alias, _)| alias.starts_with(OWN))
    {
        if enabled && wanted.contains(&alias) && !present.contains(&alias) {
            present.push(alias);
        } else {
            stale.push(row);
        }
    }
    let rows_removed = stale.len();
    // This app's schedules whose row is not kept go with it.
    for (row, a) in schedules.iter().flatten() {
        if a.starts_with(&OWN.replace('-', "_")) && !present.iter().any(|p| is_schedule_of(a, p)) {
            stale.push(row.clone());
        }
    }
    if !stale.is_empty() {
        let rows: Vec<&str> = stale.iter().map(String::as_str).collect();
        match delete(table, &rows) {
            Ok(()) => out.removed = rows_removed,
            Err(e) => out
                .errors
                .push(format!("removing {} rows: {e}", stale.len())),
        }
    }
    let missing: Vec<&Device> = devices
        .iter()
        .filter(|d| !present.contains(&alias(d)))
        .collect();
    let (added, errors) = add(table, &missing, shared);
    out.added = added;
    out.errors.extend(errors);
    out.rules = present.len() + out.added;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Window;

    /// A table in memory. `fail` names a call to refuse.
    #[derive(Default)]
    struct Fake {
        rows: Vec<(String, Vec<(String, String)>)>,
        next: u32,
        fail: Option<&'static str>,
        /// Write messages received.
        messages: usize,
        /// Keeps schedules in `Device.Schedules.`, as TR-181 2.17 on.
        shared: bool,
    }

    impl Fake {
        fn value(&self, row: &str, name: &str) -> String {
            let params = &self.rows.iter().find(|(p, _)| p == row).unwrap().1;
            params
                .iter()
                .rev()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        }
        fn own(&self) -> Vec<&str> {
            self.rows
                .iter()
                .map(|(p, _)| p.as_str())
                .filter(|p| p.starts_with(TABLE) && p.matches('.').count() == 4)
                .collect()
        }
        fn shared() -> Self {
            Fake {
                shared: true,
                ..Default::default()
            }
        }
    }

    impl Table for Fake {
        fn rows(&mut self) -> Result<Vec<(String, String, bool)>, String> {
            Ok(self
                .own()
                .into_iter()
                .map(|p| {
                    (
                        p.to_string(),
                        self.value(p, "Alias"),
                        self.value(p, "Enable") == "true",
                    )
                })
                .collect())
        }
        fn add_all(&mut self, rows: &[(&str, &[(&str, &str)])]) -> Result<Vec<String>, String> {
            self.messages += 1;
            if self.fail == Some("schedule") && rows.iter().any(|(t, _)| t.ends_with("Schedule.")) {
                return Err("refused".into());
            }
            // As the iopsys stack does.
            let bad_alias = |(k, v): &&(&str, &str)| {
                *k == "Alias" && !v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            };
            if rows
                .iter()
                .any(|(t, p)| *t == SCHEDULES && p.iter().any(|kv| bad_alias(&kv)))
            {
                return Err("USP error 7004".into());
            }
            let mut made = Vec::new();
            for (table, params) in rows {
                self.next += 1;
                let path = format!("{table}{}.", self.next);
                self.rows.push((
                    path.clone(),
                    params
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                ));
                made.push(path);
            }
            Ok(made)
        }
        fn set_all(&mut self, objects: &[(&str, &[(&str, &str)])]) -> Result<(), String> {
            self.messages += 1;
            for (row, params) in objects {
                let at = self
                    .rows
                    .iter()
                    .position(|(p, _)| p == row)
                    .ok_or("no such row")?;
                self.rows[at]
                    .1
                    .extend(params.iter().map(|(k, v)| (k.to_string(), v.to_string())));
            }
            Ok(())
        }
        fn delete_all(&mut self, rows: &[&str]) -> Result<(), String> {
            self.messages += 1;
            // As the iopsys Broker does: the two tables are two USP Services.
            let schedules = rows.iter().filter(|r| r.starts_with(SCHEDULES)).count();
            if schedules != 0 && schedules != rows.len() {
                return Err("USP error 7005".into());
            }
            self.rows
                .retain(|(p, _)| !rows.iter().any(|r| p.starts_with(r)));
            Ok(())
        }
        fn schedules(&mut self) -> Option<Vec<(String, String)>> {
            if !self.shared {
                return None;
            }
            let paths: Vec<String> = self
                .rows
                .iter()
                .map(|(p, _)| p.clone())
                .filter(|p| p.starts_with(SCHEDULES))
                .collect();
            Some(
                paths
                    .into_iter()
                    .map(|p| {
                        let a = self.value(&p, "Alias");
                        (p, a)
                    })
                    .collect(),
            )
        }
    }

    fn always(mac: &str) -> Device {
        Device {
            mac: mac.into(),
            rule: Rule::Always,
        }
    }

    fn evenings(mac: &str, minutes: u16) -> Device {
        let window = Window {
            days: [true, true, false, false, false, false, false],
            start: 21 * 60,
            minutes,
        };
        Device {
            mac: mac.into(),
            rule: Rule::During(vec![window]),
        }
    }

    #[test]
    fn adds_rows_with_their_windows_and_enables_them_last() {
        let mut t = Fake::default();
        let out = reconcile(
            &mut t,
            &[
                always("02:00:00:00:00:0A"),
                evenings("02:00:00:00:00:0B", 60),
            ],
        );
        assert_eq!(
            (out.rules, out.added, out.removed, out.errors.len()),
            (2, 2, 0, 0)
        );
        let scheduled = t.own()[1].to_string();
        assert_eq!(t.value(&scheduled, "PhysAddress"), "02:00:00:00:00:0B");
        assert_eq!(
            (
                t.value(&scheduled, "AccessPolicy"),
                t.value(&scheduled, "Enable")
            ),
            ("Allow".to_string(), "true".to_string())
        );
        // Blocked Monday and Tuesday 21:00 to 22:00, so allowed before and
        // after on those days, and all day on the others.
        let schedule = |n: u32| {
            let w = format!("{scheduled}Schedule.{n}.");
            (
                t.value(&w, "Day"),
                t.value(&w, "StartTime"),
                t.value(&w, "Duration"),
            )
        };
        assert_eq!(
            schedule(3),
            ("Monday,Tuesday".into(), "00:00".into(), "75600".into())
        );
        assert_eq!(
            schedule(4),
            ("Monday,Tuesday".into(), "22:00".into(), "7200".into())
        );
        assert_eq!(
            schedule(5),
            (
                "Wednesday,Thursday,Friday,Saturday,Sunday".into(),
                "00:00".into(),
                "86400".into()
            )
        );
        let always = t.own()[0].to_string();
        assert_eq!(t.value(&always, "AccessPolicy"), "Deny");
    }

    #[test]
    fn a_household_goes_in_with_three_messages_however_many_devices() {
        let mut t = Fake::default();
        let devices: Vec<Device> = (0..10)
            .map(|i| evenings(&format!("02:00:00:00:00:{i:02X}"), 60))
            .collect();
        let out = reconcile(&mut t, &devices);
        assert_eq!((out.added, out.errors.len()), (10, 0));
        assert_eq!(t.messages, 3, "rows, schedules, enable");
        t.messages = 0;
        let out = reconcile(&mut t, &[]);
        assert_eq!((out.removed, t.messages), (10, 1));
    }

    #[test]
    fn an_unchanged_policy_changes_nothing() {
        let mut t = Fake::default();
        let devices = [
            always("02:00:00:00:00:0A"),
            evenings("02:00:00:00:00:0B", 60),
        ];
        reconcile(&mut t, &devices);
        let before = t.rows.len();
        let out = reconcile(&mut t, &devices);
        assert_eq!((out.rules, out.added, out.removed), (2, 0, 0));
        assert_eq!(t.rows.len(), before);
    }

    #[test]
    fn a_changed_rule_replaces_its_row_and_a_dropped_device_loses_its() {
        let mut t = Fake::default();
        reconcile(
            &mut t,
            &[
                always("02:00:00:00:00:0A"),
                evenings("02:00:00:00:00:0B", 60),
            ],
        );
        let out = reconcile(&mut t, &[evenings("02:00:00:00:00:0B", 90)]);
        assert_eq!((out.rules, out.added, out.removed), (1, 1, 2));
        assert_eq!(t.own().len(), 1);
    }

    #[test]
    fn rows_it_did_not_make_are_never_touched() {
        let mut t = Fake::default();
        let theirs = t
            .add_all(&[(TABLE, &[("Alias", "cpe-1"), ("Enable", "true")])])
            .unwrap()
            .remove(0);
        reconcile(&mut t, &[always("02:00:00:00:00:0A")]);
        let out = reconcile(&mut t, &[]);
        assert_eq!((out.rules, out.removed), (0, 1));
        assert_eq!(t.own(), [theirs.as_str()]);
    }

    #[test]
    fn a_row_whose_windows_were_refused_is_removed_not_left_blocking() {
        let mut t = Fake {
            fail: Some("schedule"),
            ..Default::default()
        };
        let out = reconcile(&mut t, &[evenings("02:00:00:00:00:0B", 60)]);
        assert_eq!((out.rules, out.added, out.errors.len()), (0, 0, 1));
        assert!(t.own().is_empty());
    }

    #[test]
    fn a_row_left_disabled_by_a_crash_is_made_again() {
        let mut t = Fake::default();
        let device = always("02:00:00:00:00:0A");
        let a = alias(&device);
        t.add_all(&[(TABLE, &[("Alias", &a), ("Enable", "false")])])
            .unwrap();
        let out = reconcile(&mut t, &[device]);
        assert_eq!((out.rules, out.added, out.removed), (1, 1, 1));
        let row = t.own()[0].to_string();
        assert_eq!(t.value(&row, "Enable"), "true");
    }

    #[test]
    fn with_shared_schedules_each_row_names_its_own() {
        let mut t = Fake::shared();
        let out = reconcile(
            &mut t,
            &[
                always("02:00:00:00:00:0A"),
                evenings("02:00:00:00:00:0B", 60),
            ],
        );
        assert_eq!((out.added, out.errors.len()), (2, 0));
        assert_eq!(t.messages, 3, "schedules, rows, enable");
        let rows = t.own();
        let (always, scheduled) = (rows[0].to_string(), rows[1].to_string());
        assert_eq!(t.value(&always, "ScheduleRef"), "");
        assert_eq!(t.value(&always, "AccessPolicy"), "Deny");
        let refs = t.value(&scheduled, "ScheduleRef");
        let refs: Vec<&str> = refs.split(',').collect();
        assert_eq!(refs.len(), 3);
        let first = format!("{}.", refs[0]);
        assert_eq!(
            (t.value(&first, "Day"), t.value(&first, "StartTime")),
            ("Monday,Tuesday".into(), "00:00".into())
        );
        assert_eq!(
            t.value(&first, "Alias"),
            schedule_alias(&t.value(&scheduled, "Alias"), 1)
        );
        assert_eq!(t.value(&scheduled, "Enable"), "true");
    }

    #[test]
    fn with_shared_schedules_removing_a_row_removes_its_schedules() {
        let mut t = Fake::shared();
        let theirs = t
            .add_all(&[(SCHEDULES, &[("Alias", "cpe_1")])])
            .unwrap()
            .remove(0);
        reconcile(&mut t, &[evenings("02:00:00:00:00:0B", 60)]);
        assert_eq!(t.schedules().unwrap().len(), 4);
        t.messages = 0;
        let out = reconcile(&mut t, &[]);
        assert_eq!((out.removed, t.messages), (1, 2), "rows, then schedules");
        assert!(t.own().is_empty());
        let left: Vec<String> = t.schedules().unwrap().into_iter().map(|(p, _)| p).collect();
        assert_eq!(left, [theirs]);
    }

    #[test]
    fn with_shared_schedules_a_refused_row_takes_its_schedules_back() {
        struct NoRows(Fake);
        impl Table for NoRows {
            fn rows(&mut self) -> Result<Vec<(String, String, bool)>, String> {
                self.0.rows()
            }
            fn add_all(&mut self, rows: &[(&str, &[(&str, &str)])]) -> Result<Vec<String>, String> {
                if rows.iter().any(|(t, _)| *t == TABLE) {
                    return Err("refused".into());
                }
                self.0.add_all(rows)
            }
            fn set_all(&mut self, objects: &[(&str, &[(&str, &str)])]) -> Result<(), String> {
                self.0.set_all(objects)
            }
            fn delete_all(&mut self, rows: &[&str]) -> Result<(), String> {
                self.0.delete_all(rows)
            }
            fn schedules(&mut self) -> Option<Vec<(String, String)>> {
                self.0.schedules()
            }
        }
        let mut t = NoRows(Fake::shared());
        let out = reconcile(&mut t, &[evenings("02:00:00:00:00:0B", 60)]);
        assert_eq!((out.added, out.errors.len()), (0, 1));
        assert!(t.schedules().unwrap().is_empty());
    }

    #[test]
    fn with_shared_schedules_a_changed_rule_replaces_its_row_and_schedules() {
        let mut t = Fake::shared();
        reconcile(&mut t, &[evenings("02:00:00:00:00:0B", 60)]);
        let out = reconcile(&mut t, &[evenings("02:00:00:00:00:0B", 90)]);
        assert_eq!(
            (out.rules, out.added, out.removed, out.errors.len()),
            (1, 1, 1, 0)
        );
        let row = t.own()[0].to_string();
        let alias = t.value(&row, "Alias");
        let schedules = t.schedules().unwrap();
        assert_eq!(schedules.len(), 3);
        assert!(schedules.iter().all(|(_, a)| is_schedule_of(a, &alias)));
    }
}
