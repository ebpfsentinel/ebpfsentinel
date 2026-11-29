use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ports::secondary::metrics_port::MetricsPort;

pub use domain::firewall::schedule::{DayOfWeek, parse_day, parse_time_range};

/// A schedule defines time windows when a firewall rule is active.
#[derive(Debug, Clone)]
pub struct Schedule {
    pub id: String,
    pub entries: Vec<ScheduleEntry>,
}

/// A single time window within a schedule.
#[derive(Debug, Clone)]
pub struct ScheduleEntry {
    pub days: Vec<DayOfWeek>,
    /// Start time as minutes since midnight (0-1439).
    pub start_minutes: u16,
    /// End time as minutes since midnight (0-1439).
    pub end_minutes: u16,
}

/// Maps rule IDs to their schedule IDs.
pub type RuleScheduleMap = HashMap<String, String>;

/// Service that evaluates time-based rule activation.
///
/// Designed to be called periodically (every 60s) from a `tokio::time::interval`.
/// Returns the set of rule IDs that should be active at the current time.
#[derive(Default)]
pub struct ScheduleService {
    schedules: HashMap<String, Schedule>,
    /// Maps `rule_id` → `schedule_id`.
    rule_schedule: RuleScheduleMap,
    /// Currently active rule IDs (for edge-triggered reload detection).
    active_rules: HashSet<String>,
    metrics: Option<Arc<dyn MetricsPort>>,
}

impl ScheduleService {
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the metrics port for recording schedule metrics.
    pub fn set_metrics(&mut self, metrics: Arc<dyn MetricsPort>) {
        self.metrics = Some(metrics);
    }

    /// Load schedules and rule-schedule mappings.
    pub fn reload(&mut self, schedules: HashMap<String, Schedule>, rule_schedule: RuleScheduleMap) {
        let sched_count = schedules.len();
        let rule_count = rule_schedule.len();
        self.schedules = schedules;
        self.rule_schedule = rule_schedule;
        if let Some(ref m) = self.metrics {
            m.set_rules_loaded("schedules", sched_count as u64);
        }
        tracing::info!(
            schedules = sched_count,
            rules = rule_count,
            "schedules reloaded"
        );
    }

    /// Evaluate all schedules against the given day and minutes.
    ///
    /// Returns `Some(active_rule_ids)` if the active set changed, `None` if unchanged.
    pub fn evaluate_at(&mut self, day: DayOfWeek, minutes: u16) -> Option<HashSet<String>> {
        let mut new_active = HashSet::new();

        for (rule_id, schedule_id) in &self.rule_schedule {
            if let Some(schedule) = self.schedules.get(schedule_id)
                && is_active(schedule, day, minutes)
            {
                new_active.insert(rule_id.clone());
            }
        }

        if new_active == self.active_rules {
            None
        } else {
            tracing::info!(active = new_active.len(), "schedule active set changed");
            if let Some(ref m) = self.metrics {
                m.set_rules_loaded("schedule_active", new_active.len() as u64);
            }
            self.active_rules.clone_from(&new_active);
            Some(new_active)
        }
    }

    /// Return the current set of active scheduled rules.
    pub fn active_rules(&self) -> &HashSet<String> {
        &self.active_rules
    }

    /// Check if a specific rule is currently active.
    ///
    /// Rules without a schedule are always active.
    pub fn is_rule_active(&self, rule_id: &str) -> bool {
        if !self.rule_schedule.contains_key(rule_id) {
            return true;
        }
        self.active_rules.contains(rule_id)
    }
}

/// Check if a schedule is active at the given day + time (minutes since midnight).
fn is_active(schedule: &Schedule, day: DayOfWeek, minutes: u16) -> bool {
    schedule.entries.iter().any(|entry| {
        entry.days.contains(&day) && minutes >= entry.start_minutes && minutes < entry.end_minutes
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_schedule(days: Vec<DayOfWeek>, start: u16, end: u16) -> Schedule {
        Schedule {
            id: "test".to_string(),
            entries: vec![ScheduleEntry {
                days,
                start_minutes: start,
                end_minutes: end,
            }],
        }
    }

    #[test]
    fn schedule_active_within_window() {
        let sched = make_schedule(vec![DayOfWeek::Mon], 480, 1080);
        assert!(is_active(&sched, DayOfWeek::Mon, 720)); // 12:00
    }

    #[test]
    fn schedule_inactive_outside_window() {
        let sched = make_schedule(vec![DayOfWeek::Mon], 480, 1080);
        assert!(!is_active(&sched, DayOfWeek::Mon, 1140)); // 19:00
    }

    #[test]
    fn schedule_inactive_wrong_day() {
        let sched = make_schedule(vec![DayOfWeek::Mon], 480, 1080);
        assert!(!is_active(&sched, DayOfWeek::Tue, 720));
    }

    #[test]
    fn schedule_boundary_start_inclusive() {
        let sched = make_schedule(vec![DayOfWeek::Mon], 480, 1080);
        assert!(is_active(&sched, DayOfWeek::Mon, 480)); // exactly at start
    }

    #[test]
    fn schedule_boundary_end_exclusive() {
        let sched = make_schedule(vec![DayOfWeek::Mon], 480, 1080);
        assert!(!is_active(&sched, DayOfWeek::Mon, 1080)); // exactly at end
    }

    #[test]
    fn edge_triggered_no_change() {
        let mut svc = ScheduleService::new();
        // Empty service with no rules → empty active set matches initial state → None
        let result = svc.evaluate_at(DayOfWeek::Mon, 720);
        assert!(result.is_none());
    }

    #[test]
    fn edge_triggered_detects_change() {
        let mut svc = ScheduleService::new();
        let mut schedules = HashMap::new();
        schedules.insert(
            "biz".to_string(),
            make_schedule(vec![DayOfWeek::Mon], 480, 1080),
        );
        let mut rule_schedule = HashMap::new();
        rule_schedule.insert("r1".to_string(), "biz".to_string());
        svc.reload(schedules, rule_schedule);

        // First eval: active set changes from {} to {r1} → Some
        let result = svc.evaluate_at(DayOfWeek::Mon, 720);
        assert!(result.is_some());
        assert!(result.unwrap().contains("r1"));

        // Second eval same time → no change → None
        let result2 = svc.evaluate_at(DayOfWeek::Mon, 720);
        assert!(result2.is_none());

        // Third eval outside window → change back to {} → Some
        let result3 = svc.evaluate_at(DayOfWeek::Mon, 1200);
        assert!(result3.is_some());
        assert!(result3.unwrap().is_empty());
    }

    #[test]
    fn unscheduled_rules_always_active() {
        let svc = ScheduleService::new();
        assert!(svc.is_rule_active("unscheduled-rule"));
    }

    #[test]
    fn scheduled_rule_inactive_when_schedule_missing() {
        let mut svc = ScheduleService::new();
        let mut rule_schedule = HashMap::new();
        rule_schedule.insert("rule-1".to_string(), "business".to_string());
        svc.reload(HashMap::new(), rule_schedule);
        assert!(!svc.is_rule_active("rule-1"));
    }

    #[test]
    fn scheduled_rule_active_in_window() {
        let mut svc = ScheduleService::new();
        let mut schedules = HashMap::new();
        schedules.insert(
            "business".to_string(),
            make_schedule(
                vec![
                    DayOfWeek::Mon,
                    DayOfWeek::Tue,
                    DayOfWeek::Wed,
                    DayOfWeek::Thu,
                    DayOfWeek::Fri,
                ],
                480,
                1080,
            ),
        );
        let mut rule_schedule = HashMap::new();
        rule_schedule.insert("guest-wifi".to_string(), "business".to_string());
        svc.reload(schedules, rule_schedule);

        // Monday 12:00 → active
        svc.evaluate_at(DayOfWeek::Mon, 720);
        assert!(svc.is_rule_active("guest-wifi"));

        // Sunday 12:00 → inactive
        svc.evaluate_at(DayOfWeek::Sun, 720);
        assert!(!svc.is_rule_active("guest-wifi"));
    }
}
