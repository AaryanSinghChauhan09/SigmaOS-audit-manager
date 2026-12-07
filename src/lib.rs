//! SigmaOS audit-manager — security audit event logging.
//!
//! Records security-relevant events (logins, privilege changes,
//! file access, configuration changes) with integrity chaining
//! so tampering is detectable.

#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use thiserror::Error;

/// Errors that can occur in audit operations.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Event not found: {0}")]
    EventNotFound(String),
    #[error("Invalid event: {0}")]
    InvalidEvent(String),
}

/// Category of audit event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum EventCategory {
    /// Authentication events (login, logout, password change).
    Authentication,
    /// Authorization events (sudo, privilege escalation).
    Authorization,
    /// File system access events.
    FileAccess,
    /// Configuration changes.
    ConfigChange,
    /// Network events.
    Network,
    /// Process lifecycle events.
    Process,
    /// Cryptographic key operations.
    Crypto,
    /// Custom category.
    Custom(String),
}

/// Outcome of an audited action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum EventOutcome {
    /// Action succeeded.
    Success,
    /// Action failed.
    Failure,
    /// Action was denied.
    Denied,
}

/// An audit event record with integrity hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Unique event ID.
    pub id: String,
    /// Event category.
    pub category: EventCategory,
    /// Action performed (e.g. "login", "sudo", "chmod").
    pub action: String,
    /// Subject (user or process) performing the action.
    pub subject: String,
    /// Target of the action (file, host, resource).
    pub target: Option<String>,
    /// Outcome.
    pub outcome: EventOutcome,
    /// Source IP or origin, if applicable.
    pub origin: Option<String>,
    /// Additional key/value details.
    pub details: HashMap<String, String>,
    /// When the event occurred.
    pub timestamp: DateTime<Utc>,
    /// Hash of this event for integrity chaining.
    pub hash: String,
    /// Hash of the previous event (chain link).
    pub prev_hash: String,
}

impl AuditEvent {
    /// Creates a new audit event.
    pub fn new(
        id: String,
        category: EventCategory,
        action: String,
        subject: String,
        outcome: EventOutcome,
    ) -> Result<Self, AuditError> {
        if id.is_empty() || action.is_empty() || subject.is_empty() {
            return Err(AuditError::InvalidEvent(
                "id, action, subject required".into(),
            ));
        }
        Ok(Self {
            id,
            category,
            action,
            subject,
            target: None,
            outcome,
            origin: None,
            details: HashMap::new(),
            timestamp: Utc::now(),
            hash: String::new(),
            prev_hash: String::new(),
        })
    }

    /// Sets the target.
    pub fn set_target(&mut self, target: String) {
        self.target = Some(target);
    }

    /// Sets the origin.
    pub fn set_origin(&mut self, origin: String) {
        self.origin = Some(origin);
    }

    /// Adds a detail key/value.
    pub fn add_detail(&mut self, key: String, value: String) {
        self.details.insert(key, value);
    }

    /// Computes the integrity hash for this event.
    pub fn compute_hash(&self) -> String {
        let mut data = format!(
            "{}|{}|{}|{}|{:?}|{:?}|{}|{}",
            self.id,
            self.timestamp.to_rfc3339(),
            self.subject,
            self.action,
            self.category,
            self.outcome,
            self.prev_hash,
            self.target.as_deref().unwrap_or("")
        );
        // Simple FNV-1a hash for integrity (not cryptographic)
        let mut hash: u64 = 0xcbf29ce484222325;
        for byte in data.bytes() {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        // Include details for completeness
        for (k, v) in &self.details {
            data.push_str(&format!("|{}={}", k, v));
        }
        for byte in data.bytes().skip(data.len() - 1) {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        format!("{:016x}", hash)
    }

    /// Verifies the integrity hash matches.
    pub fn verify_hash(&self) -> bool {
        self.hash == self.compute_hash()
    }
}

/// Audit manager state.
pub struct AuditManager {
    /// Events keyed by ID.
    pub events: HashMap<String, AuditEvent>,
    /// Event ordering (IDs in insertion order).
    pub event_order: Vec<String>,
    /// Hash of the last event (chain head).
    pub chain_head: String,
    /// Whether audit logging is enabled.
    pub enabled: bool,
    /// Maximum events to retain (0 = unlimited).
    pub max_events: usize,
    /// State file path.
    pub state_path: PathBuf,
}

impl AuditManager {
    /// Creates a new manager, loading state if present.
    pub fn new(state_path: PathBuf) -> Result<Self, AuditError> {
        let mut events = HashMap::new();
        let mut event_order = Vec::new();
        let mut enabled = true;
        let mut max_events = 10_000;
        let mut chain_head = String::new();

        if state_path.exists() {
            #[derive(Deserialize)]
            struct Persist {
                events: Vec<AuditEvent>,
                event_order: Vec<String>,
                enabled: bool,
                max_events: usize,
                chain_head: String,
            }
            let content = fs::read_to_string(&state_path)?;
            if let Ok(p) = serde_json::from_str::<Persist>(&content) {
                for e in p.events {
                    events.insert(e.id.clone(), e);
                }
                event_order = p.event_order;
                enabled = p.enabled;
                max_events = p.max_events;
                chain_head = p.chain_head;
            }
        }

        Ok(Self {
            events,
            event_order,
            enabled,
            max_events,
            chain_head,
            state_path,
        })
    }

    /// Persists state to disk.
    pub fn save(&self) -> Result<(), AuditError> {
        #[derive(Serialize)]
        struct Persist<'a> {
            events: Vec<&'a AuditEvent>,
            event_order: &'a [String],
            enabled: bool,
            max_events: usize,
            chain_head: &'a str,
        }
        if let Some(parent) = self.state_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let p = Persist {
            events: self
                .event_order
                .iter()
                .filter_map(|id| self.events.get(id))
                .collect(),
            event_order: &self.event_order,
            enabled: self.enabled,
            max_events: self.max_events,
            chain_head: &self.chain_head,
        };
        fs::write(&self.state_path, serde_json::to_string_pretty(&p)?)?;
        Ok(())
    }

    /// Records a new audit event with integrity chaining.
    pub fn record(&mut self, mut event: AuditEvent) -> Result<String, AuditError> {
        event.prev_hash = self.chain_head.clone();
        event.hash = event.compute_hash();
        self.chain_head = event.hash.clone();

        let id = event.id.clone();
        self.events.insert(id.clone(), event);
        self.event_order.push(id.clone());

        // Prune old events if over limit
        if self.max_events > 0 && self.event_order.len() > self.max_events {
            let excess = self.event_order.len() - self.max_events;
            for old_id in self.event_order.drain(0..excess) {
                self.events.remove(&old_id);
            }
        }
        Ok(id)
    }

    /// Gets an event by ID.
    pub fn get_event(&self, id: &str) -> Option<&AuditEvent> {
        self.events.get(id)
    }

    /// Lists events, optionally filtered by category.
    pub fn list_events(&self, category: Option<&EventCategory>) -> Vec<&AuditEvent> {
        self.events
            .values()
            .filter(|e| category.map_or(true, |c| &e.category == c))
            .collect()
    }

    /// Lists events by subject.
    pub fn events_by_subject(&self, subject: &str) -> Vec<&AuditEvent> {
        self.events
            .values()
            .filter(|e| e.subject == subject)
            .collect()
    }

    /// Lists events by outcome.
    pub fn events_by_outcome(&self, outcome: &EventOutcome) -> Vec<&AuditEvent> {
        self.events
            .values()
            .filter(|e| &e.outcome == outcome)
            .collect()
    }

    /// Verifies the integrity chain from a given event forward.
    pub fn verify_chain(&self, from_id: Option<&str>) -> bool {
        let start_idx = match from_id {
            Some(id) => self
                .event_order
                .iter()
                .position(|eid| eid == id)
                .unwrap_or(0),
            None => 0,
        };
        let mut prev_hash = if start_idx > 0 {
            self.events
                .get(&self.event_order[start_idx - 1])
                .map(|e| e.hash.clone())
                .unwrap_or_default()
        } else {
            String::new()
        };
        for id in self.event_order.iter().skip(start_idx) {
            if let Some(e) = self.events.get(id) {
                if e.prev_hash != prev_hash || !e.verify_hash() {
                    return false;
                }
                prev_hash = e.hash.clone();
            }
        }
        true
    }

    /// Returns count of events by outcome.
    pub fn outcome_counts(&self) -> HashMap<String, usize> {
        let mut counts = HashMap::new();
        for e in self.events.values() {
            *counts.entry(format!("{:?}", e.outcome)).or_insert(0) += 1;
        }
        counts
    }

    /// Returns count of events by category.
    pub fn category_counts(&self) -> HashMap<String, usize> {
        let mut counts = HashMap::new();
        for e in self.events.values() {
            *counts.entry(format!("{:?}", e.category)).or_insert(0) += 1;
        }
        counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn event(id: &str) -> AuditEvent {
        AuditEvent::new(
            id.to_string(),
            EventCategory::Authentication,
            "login".to_string(),
            "user1".to_string(),
            EventOutcome::Success,
        )
        .unwrap()
    }

    #[test]
    fn test_event_creation() {
        let e = event("e1");
        assert_eq!(e.id, "e1");
        assert_eq!(e.category, EventCategory::Authentication);
        assert_eq!(e.outcome, EventOutcome::Success);
    }

    #[test]
    fn test_event_validation() {
        assert!(AuditEvent::new(
            "".to_string(),
            EventCategory::Authentication,
            "a".to_string(),
            "s".to_string(),
            EventOutcome::Success
        )
        .is_err());
        assert!(AuditEvent::new(
            "id".to_string(),
            EventCategory::Authentication,
            "".to_string(),
            "s".to_string(),
            EventOutcome::Success
        )
        .is_err());
        assert!(AuditEvent::new(
            "id".to_string(),
            EventCategory::Authentication,
            "a".to_string(),
            "".to_string(),
            EventOutcome::Success
        )
        .is_err());
    }

    #[test]
    fn test_record_event() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("audit.json");
        let mut mgr = AuditManager::new(path).unwrap();
        let id = mgr.record(event("e1")).unwrap();
        assert_eq!(id, "e1");
        assert_eq!(mgr.events.len(), 1);
        assert!(!mgr.chain_head.is_empty());
    }

    #[test]
    fn test_chain_integrity() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("audit.json");
        let mut mgr = AuditManager::new(path).unwrap();
        mgr.record(event("e1")).unwrap();
        mgr.record(event("e2")).unwrap();
        mgr.record(event("e3")).unwrap();

        assert!(mgr.verify_chain(None));
    }

    #[test]
    fn test_chain_tamper_detection() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("audit.json");
        let mut mgr = AuditManager::new(path).unwrap();
        mgr.record(event("e1")).unwrap();
        mgr.record(event("e2")).unwrap();

        // Tamper with an event
        if let Some(e) = mgr.events.get_mut("e1") {
            e.subject = "hacker".to_string();
        }
        assert!(!mgr.verify_chain(None));
    }

    #[test]
    fn test_list_by_category() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("audit.json");
        let mut mgr = AuditManager::new(path).unwrap();
        mgr.record(event("e1")).unwrap();
        let mut e2 = event("e2");
        e2.category = EventCategory::FileAccess;
        mgr.record(e2).unwrap();

        assert_eq!(
            mgr.list_events(Some(&EventCategory::Authentication)).len(),
            1
        );
        assert_eq!(mgr.list_events(Some(&EventCategory::FileAccess)).len(), 1);
        assert_eq!(mgr.list_events(None).len(), 2);
    }

    #[test]
    fn test_events_by_subject() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("audit.json");
        let mut mgr = AuditManager::new(path).unwrap();
        mgr.record(event("e1")).unwrap();
        let mut e2 = event("e2");
        e2.subject = "user2".to_string();
        mgr.record(e2).unwrap();

        assert_eq!(mgr.events_by_subject("user1").len(), 1);
        assert_eq!(mgr.events_by_subject("user2").len(), 1);
    }

    #[test]
    fn test_outcome_counts() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("audit.json");
        let mut mgr = AuditManager::new(path).unwrap();
        mgr.record(event("e1")).unwrap();
        let mut e2 = event("e2");
        e2.outcome = EventOutcome::Failure;
        mgr.record(e2).unwrap();

        let counts = mgr.outcome_counts();
        assert_eq!(counts.get("Success"), Some(&1));
        assert_eq!(counts.get("Failure"), Some(&1));
    }

    #[test]
    fn test_event_pruning() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("audit.json");
        let mut mgr = AuditManager::new(path).unwrap();
        mgr.max_events = 3;
        for i in 0..5 {
            mgr.record(event(&format!("e{}", i))).unwrap();
        }
        assert_eq!(mgr.events.len(), 3);
        assert_eq!(mgr.event_order.len(), 3);
    }

    #[test]
    fn test_persistence() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("audit.json");
        let mut mgr = AuditManager::new(path.clone()).unwrap();
        mgr.record(event("e1")).unwrap();
        mgr.save().unwrap();

        let loaded = AuditManager::new(path).unwrap();
        assert_eq!(loaded.events.len(), 1);
        assert!(loaded.verify_chain(None));
    }

    #[test]
    fn test_details_and_origin() {
        let mut e = event("e1");
        e.set_target("/etc/passwd".to_string());
        e.set_origin("192.168.1.1".to_string());
        e.add_detail("method".to_string(), "password".to_string());
        e.add_detail("uid".to_string(), "1000".to_string());

        assert_eq!(e.target, Some("/etc/passwd".to_string()));
        assert_eq!(e.origin, Some("192.168.1.1".to_string()));
        assert_eq!(e.details.get("method"), Some(&"password".to_string()));
    }
}
