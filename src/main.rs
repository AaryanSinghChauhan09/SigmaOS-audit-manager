use sigmaos_audit_manager::{AuditEvent, AuditManager, EventCategory, EventOutcome};
use std::path::PathBuf;
use std::process;

fn state_path() -> PathBuf {
    dirs::state_dir()
        .map(|p| p.join("sigmaos/audit-manager.json"))
        .unwrap_or_else(|| PathBuf::from("/var/lib/sigmaos/audit-manager.json"))
}

fn parse_category(s: &str) -> EventCategory {
    match s {
        "authentication" | "auth" => EventCategory::Authentication,
        "authorization" => EventCategory::Authorization,
        "file" | "fileaccess" => EventCategory::FileAccess,
        "config" => EventCategory::ConfigChange,
        "network" => EventCategory::Network,
        "process" => EventCategory::Process,
        "crypto" => EventCategory::Crypto,
        _ => EventCategory::Custom(s.to_string()),
    }
}

fn parse_outcome(s: &str) -> EventOutcome {
    match s {
        "success" | "ok" => EventOutcome::Success,
        "failure" | "fail" => EventOutcome::Failure,
        "denied" => EventOutcome::Denied,
        _ => EventOutcome::Failure,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <command> [args]", args[0]);
        eprintln!("Commands:");
        eprintln!("  record <id> <category> <action> <subject> <outcome> [target] [origin]");
        eprintln!("  get <id>                  Show event");
        eprintln!("  list [category]           List events");
        eprintln!("  by-subject <subject>      Events by subject");
        eprintln!("  by-outcome <outcome>      Events by outcome");
        eprintln!("  verify                    Verify integrity chain");
        eprintln!("  stats                     Show statistics");
        eprintln!("  max-events <n>            Set max events (0=unlimited)");
        eprintln!("  path                      Show state path");
        process::exit(1);
    }

    let mut mgr = AuditManager::new(state_path())?;

    match args[1].as_str() {
        "record" => {
            if args.len() < 7 {
                eprintln!("Usage: {} record <id> <category> <action> <subject> <outcome> [target] [origin]", args[0]);
                process::exit(1);
            }
            let mut event = AuditEvent::new(
                args[2].clone(),
                parse_category(&args[3]),
                args[4].clone(),
                args[5].clone(),
                EventOutcome::Failure,
            )?;
            if let Some(outcome) = args.get(6) {
                event.outcome = parse_outcome(outcome);
            }
            if let Some(target) = args.get(7) {
                event.set_target(target.clone());
            }
            if let Some(origin) = args.get(8) {
                event.set_origin(origin.clone());
            }
            let id = mgr.record(event)?;
            mgr.save()?;
            println!("Recorded {}", id);
        }
        "get" => {
            if args.len() < 3 {
                eprintln!("Usage: {} get <id>", args[0]);
                process::exit(1);
            }
            match mgr.get_event(&args[2]) {
                Some(e) => println!("{}", serde_json::to_string_pretty(e)?),
                None => {
                    eprintln!("Event not found");
                    process::exit(1);
                }
            }
        }
        "list" => {
            let cat = args.get(2).map(|s| parse_category(s));
            let cat_ref = cat.as_ref();
            for e in mgr.list_events(cat_ref) {
                println!(
                    "{} {} {} {} {:?}",
                    e.id, e.timestamp, e.subject, e.action, e.outcome
                );
            }
        }
        "by-subject" => {
            if args.len() < 3 {
                eprintln!("Usage: {} by-subject <subject>", args[0]);
                process::exit(1);
            }
            for e in mgr.events_by_subject(&args[2]) {
                println!("{} {} {} {:?}", e.id, e.timestamp, e.action, e.outcome);
            }
        }
        "by-outcome" => {
            if args.len() < 3 {
                eprintln!("Usage: {} by-outcome <outcome>", args[0]);
                process::exit(1);
            }
            for e in mgr.events_by_outcome(&parse_outcome(&args[2])) {
                println!("{} {} {} {}", e.id, e.timestamp, e.subject, e.action);
            }
        }
        "verify" => {
            if mgr.verify_chain(None) {
                println!("Chain integrity: OK");
            } else {
                println!("Chain integrity: FAILED");
                process::exit(1);
            }
        }
        "stats" => {
            println!("Audit Statistics:");
            println!("  Total events: {}", mgr.events.len());
            let outcomes = mgr.outcome_counts();
            for (outcome, count) in outcomes {
                println!("  {}: {}", outcome, count);
            }
            let cats = mgr.category_counts();
            for (cat, count) in cats {
                println!("  {}: {}", cat, count);
            }
            println!(
                "  Chain head: {}",
                &mgr.chain_head[..16.min(mgr.chain_head.len())]
            );
        }
        "max-events" => {
            if args.len() < 3 {
                eprintln!("Usage: {} max-events <n>", args[0]);
                process::exit(1);
            }
            mgr.max_events = args[2].parse()?;
            mgr.save()?;
            println!("Max events set");
        }
        "path" => println!("{}", state_path().display()),
        _ => {
            eprintln!("Unknown command: {}", args[1]);
            process::exit(1);
        }
    }
    Ok(())
}
