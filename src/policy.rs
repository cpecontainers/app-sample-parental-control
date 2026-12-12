//! The policy document: which devices of one household are blocked, and
//! when. It arrives from outside the gateway, so it is checked whole
//! before any of it is acted on.

use serde_json::Value;

pub const MAX_DEVICES: usize = 64;
pub const MAX_WINDOWS: usize = 8;
const DAYS: [(&str, &str); 7] = [
    ("mon", "Monday"),
    ("tue", "Tuesday"),
    ("wed", "Wednesday"),
    ("thu", "Thursday"),
    ("fri", "Friday"),
    ("sat", "Saturday"),
    ("sun", "Sunday"),
];

/// A stretch of the week during which a device is blocked.
#[derive(Debug, PartialEq, Clone)]
pub struct Window {
    /// Monday first.
    pub days: [bool; 7],
    /// Minutes after midnight, in the gateway's local time.
    pub start: u16,
    pub minutes: u16,
}

impl Window {
    /// The days as TR-181 writes them: `Monday,Tuesday`.
    pub fn day_names(&self) -> String {
        let names: Vec<&str> = DAYS
            .iter()
            .zip(self.days)
            .filter(|(_, on)| *on)
            .map(|((_, name), _)| *name)
            .collect();
        names.join(",")
    }

    pub fn start_time(&self) -> String {
        format!("{:02}:{:02}", self.start / 60, self.start % 60)
    }
}

const WEEK: usize = 7 * 1440;

/// The times of the week a device may be online, given the windows it is
/// blocked in: the complement, cut at midnight so that each window starts
/// and ends on one day, and with days that share the same hours merged
/// into one window. TR-181 states schedules this way round: under
/// AccessPolicy Allow a Schedule row is a time access is allowed, and
/// outside every row it is not.
pub fn allowed(blocked: &[Window]) -> Vec<Window> {
    let mut minute = vec![false; WEEK];
    for w in blocked {
        for (day, on) in w.days.iter().enumerate() {
            if *on {
                let start = day * 1440 + usize::from(w.start);
                for m in 0..usize::from(w.minutes) {
                    minute[(start + m) % WEEK] = true;
                }
            }
        }
    }
    // (start in the day, length) for each day, free stretches only.
    let mut windows: Vec<Window> = Vec::new();
    for day in 0..7 {
        let mut m = 0;
        while m < 1440 {
            if minute[day * 1440 + m] {
                m += 1;
                continue;
            }
            let from = m;
            while m < 1440 && !minute[day * 1440 + m] {
                m += 1;
            }
            let (start, minutes) = (from as u16, (m - from) as u16);
            match windows
                .iter_mut()
                .find(|w| w.start == start && w.minutes == minutes)
            {
                Some(w) => w.days[day] = true,
                None => {
                    let mut days = [false; 7];
                    days[day] = true;
                    windows.push(Window {
                        days,
                        start,
                        minutes,
                    });
                }
            }
        }
    }
    windows
}

#[derive(Debug, PartialEq, Clone)]
pub enum Rule {
    /// Blocked at all times.
    Always,
    /// Blocked during these windows and not otherwise.
    During(Vec<Window>),
}

#[derive(Debug, PartialEq, Clone)]
pub struct Device {
    /// Upper case, colon separated.
    pub mac: String,
    pub rule: Rule,
}

#[derive(Debug, PartialEq)]
pub struct Policy {
    pub version: String,
    pub devices: Vec<Device>,
}

fn mac(text: &str) -> Option<String> {
    let parts: Vec<&str> = text.split(':').collect();
    let ok = parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    ok.then(|| text.to_ascii_uppercase())
}

fn window(v: &Value) -> Result<Window, String> {
    let mut days = [false; 7];
    for d in v["days"].as_array().ok_or("a window needs days")? {
        let name = d.as_str().unwrap_or("");
        let at = DAYS
            .iter()
            .position(|(short, _)| *short == name)
            .ok_or_else(|| format!("{name:?} is not a day: use mon to sun"))?;
        days[at] = true;
    }
    if !days.contains(&true) {
        return Err("a window needs at least one day".into());
    }
    let start = v["start"]
        .as_str()
        .ok_or("a window needs a start, as HH:MM")?;
    let (h, m) = start.split_once(':').ok_or("start is HH:MM")?;
    let two = |s: &str| (s.len() == 2).then(|| s.parse::<u16>().ok()).flatten();
    let (h, m) = two(h)
        .zip(two(m))
        .filter(|(h, m)| *h < 24 && *m < 60)
        .ok_or("start is HH:MM, 00:00 to 23:59")?;
    let minutes = v["minutes"]
        .as_u64()
        .filter(|m| (1..=1440).contains(m))
        .ok_or("minutes is 1 to 1440")?;
    Ok(Window {
        days,
        start: h * 60 + m,
        minutes: minutes as u16,
    })
}

fn device(v: &Value) -> Result<Option<Device>, String> {
    let text = v["mac"].as_str().ok_or("a device needs a mac")?;
    let mac = mac(text).ok_or_else(|| format!("{text:?} is not a MAC address"))?;
    let blocked = match &v["blocked"] {
        Value::Null => false,
        Value::Bool(b) => *b,
        _ => return Err(format!("{mac}: blocked is true or false")),
    };
    let windows = match &v["schedule"] {
        Value::Null => Vec::new(),
        Value::Array(a) if a.len() <= MAX_WINDOWS => a
            .iter()
            .map(window)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{mac}: {e}"))?,
        Value::Array(_) => return Err(format!("{mac}: at most {MAX_WINDOWS} windows")),
        _ => return Err(format!("{mac}: schedule is a list")),
    };
    Ok(match (blocked, windows.is_empty()) {
        (true, _) => Some(Device {
            mac,
            rule: Rule::Always,
        }),
        (false, false) => Some(Device {
            mac,
            rule: Rule::During(windows),
        }),
        // Listed with nothing against it: the same as not listed.
        (false, true) => None,
    })
}

/// Reads and checks a policy. Any fault refuses the whole document, so
/// half a policy is never applied.
pub fn parse(text: &str) -> Result<Policy, String> {
    let doc: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    let version = doc["version"]
        .as_str()
        .filter(|v| !v.is_empty() && v.len() <= 64)
        .ok_or("the policy needs a version of 1 to 64 characters")?;
    let listed = doc["devices"]
        .as_array()
        .ok_or("the policy needs a devices list")?;
    if listed.len() > MAX_DEVICES {
        return Err(format!("at most {MAX_DEVICES} devices"));
    }
    let mut devices: Vec<Device> = Vec::new();
    for v in listed {
        if let Some(d) = device(v)? {
            if devices.iter().any(|other| other.mac == d.mac) {
                return Err(format!("{} is listed twice", d.mac));
            }
            devices.push(d);
        }
    }
    Ok(Policy {
        version: version.to_string(),
        devices,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_blocked_and_scheduled_devices() {
        let p = parse(
            r#"{"version":"7","devices":[
                {"mac":"02:00:00:00:00:0a","name":"Tablet","blocked":true},
                {"mac":"02:00:00:00:00:0B","schedule":[{"days":["mon","sun"],"start":"21:30","minutes":600}]},
                {"mac":"02:00:00:00:00:0c"}]}"#,
        )
        .unwrap();
        assert_eq!(p.version, "7");
        assert_eq!(p.devices.len(), 2);
        assert_eq!(
            p.devices[0],
            Device {
                mac: "02:00:00:00:00:0A".into(),
                rule: Rule::Always
            }
        );
        let Rule::During(w) = &p.devices[1].rule else {
            panic!()
        };
        assert_eq!(
            (
                w[0].day_names().as_str(),
                w[0].start_time().as_str(),
                w[0].minutes
            ),
            ("Monday,Sunday", "21:30", 600)
        );
    }

    #[test]
    fn any_fault_refuses_the_whole_policy() {
        let bad = [
            r#"not json"#,
            r#"{"devices":[]}"#,
            r#"{"version":"1"}"#,
            r#"{"version":"1","devices":[{"mac":"02:00:00:00:00"}]}"#,
            r#"{"version":"1","devices":[{"mac":"02:00:00:00:00:0a","blocked":"yes"}]}"#,
            r#"{"version":"1","devices":[{"mac":"02:00:00:00:00:0a","blocked":true},{"mac":"02:00:00:00:00:0A","blocked":true}]}"#,
            r#"{"version":"1","devices":[{"mac":"02:00:00:00:00:0a","schedule":[{"days":["funday"],"start":"21:00","minutes":60}]}]}"#,
            r#"{"version":"1","devices":[{"mac":"02:00:00:00:00:0a","schedule":[{"days":["mon"],"start":"24:00","minutes":60}]}]}"#,
            r#"{"version":"1","devices":[{"mac":"02:00:00:00:00:0a","schedule":[{"days":["mon"],"start":"9:00","minutes":60}]}]}"#,
            r#"{"version":"1","devices":[{"mac":"02:00:00:00:00:0a","schedule":[{"days":["mon"],"start":"21:00","minutes":0}]}]}"#,
            r#"{"version":"1","devices":[{"mac":"02:00:00:00:00:0a","schedule":[{"days":[],"start":"21:00","minutes":60}]}]}"#,
        ];
        for text in bad {
            assert!(parse(text).is_err(), "{text}");
        }
        let many: Vec<String> = (0..65)
            .map(|i| format!(r#"{{"mac":"02:00:00:00:00:{i:02x}","blocked":true}}"#))
            .collect();
        assert!(parse(&format!(
            r#"{{"version":"1","devices":[{}]}}"#,
            many.join(",")
        ))
        .is_err());
    }

    fn window(days: &[usize], start: u16, minutes: u16) -> Window {
        let mut d = [false; 7];
        for i in days {
            d[*i] = true;
        }
        Window {
            days: d,
            start,
            minutes,
        }
    }

    #[test]
    fn allowed_is_the_rest_of_the_week() {
        // Blocked Monday and Tuesday from 21:00 for an hour.
        let a = allowed(&[window(&[0, 1], 21 * 60, 60)]);
        assert_eq!(
            a,
            [
                window(&[0, 1], 0, 21 * 60),
                window(&[0, 1], 22 * 60, 120),
                window(&[2, 3, 4, 5, 6], 0, 1440)
            ]
        );
    }

    #[test]
    fn a_window_past_midnight_blocks_the_next_morning_too() {
        // Sunday 23:00 for two hours reaches into Monday.
        let a = allowed(&[window(&[6], 23 * 60, 120)]);
        assert!(a.contains(&window(&[0], 60, 1380)));
        assert!(a.contains(&window(&[6], 0, 23 * 60)));
        assert!(a.contains(&window(&[1, 2, 3, 4, 5], 0, 1440)));
    }

    #[test]
    fn blocked_all_week_leaves_nothing_allowed() {
        assert!(allowed(&[window(&[0, 1, 2, 3, 4, 5, 6], 0, 1440)]).is_empty());
    }

    #[test]
    fn an_empty_policy_is_valid() {
        assert_eq!(
            parse(r#"{"version":"1","devices":[]}"#).unwrap().devices,
            []
        );
    }
}
