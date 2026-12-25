#![forbid(unsafe_code)]

use bare_mq::simulation::{self, Config};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Command, ExitCode};

const HELP: &str = "lab simulate [--seed N] [--seeds N] [--steps N] [--connections N] [--effects N]
             [--trace PATH]
lab replay --trace PATH

Trace files include version, PRNG, config, source revision, events and final digests.
Replay compares every trace byte, including final state. Trace requires --seeds 1.
Limits: 10000 seeds, 1000000 steps/seed, 1024 connections, 256 effects.
This is a connection lifecycle simulator; MQTT and byte-stream faults are not implemented.";

fn main() -> ExitCode {
    match execute(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("lab: {error}");
            ExitCode::FAILURE
        }
    }
}

fn execute(args: Vec<String>) -> io::Result<()> {
    let Some(command) = args.first() else {
        println!("{HELP}");
        return Ok(());
    };
    if command == "--help" || command == "help" {
        println!("{HELP}");
        return Ok(());
    }
    match command.as_str() {
        "simulate" => simulate(&args[1..]),
        "replay" if args.len() == 3 && args[1] == "--trace" => replay(&args[2]),
        _ => Err(io::Error::other(HELP)),
    }
}

fn simulate(args: &[String]) -> io::Result<()> {
    let mut config = Config::default();
    let mut seeds = 1_u32;
    let mut trace_path = None;
    let mut seen = std::collections::BTreeSet::new();
    for pair in args.chunks(2) {
        if pair.len() != 2 || !seen.insert(pair[0].as_str()) {
            return Err(io::Error::other(
                "options require one value and cannot repeat",
            ));
        }
        let number = || pair[1].parse::<u64>().map_err(io::Error::other);
        match pair[0].as_str() {
            "--seed" => config.seed = number()?,
            "--steps" => config.steps = u32::try_from(number()?).map_err(io::Error::other)?,
            "--connections" => {
                config.connections = u32::try_from(number()?).map_err(io::Error::other)?
            }
            "--effects" => config.effects = u16::try_from(number()?).map_err(io::Error::other)?,
            "--seeds" => seeds = u32::try_from(number()?).map_err(io::Error::other)?,
            "--trace" => trace_path = Some(&pair[1]),
            _ => return Err(io::Error::other(format!("unknown option: {}", pair[0]))),
        }
    }
    config.validate()?;
    if seeds == 0 || seeds > 10_000 || (trace_path.is_some() && seeds != 1) {
        return Err(io::Error::other(
            "seeds must be 1..=10000; trace requires one seed",
        ));
    }
    config
        .seed
        .checked_add(u64::from(seeds - 1))
        .ok_or_else(|| io::Error::other("seed range overflows"))?;
    run_seeds(config, seeds, trace_path.map(String::as_str))
}

fn run_seeds(config: Config, seeds: u32, trace_path: Option<&str>) -> io::Result<()> {
    let source = source_revision();
    println!(
        "source {source}; simulator={} prng={}",
        simulation::VERSION,
        simulation::PRNG
    );
    let mut trace: Box<dyn Write> = match trace_path {
        Some(path) => Box::new(OpenOptions::new().write(true).create_new(true).open(path)?),
        None => Box::new(io::sink()),
    };
    writeln!(trace, "source {source}")?;
    for offset in 0..seeds {
        let current = Config {
            seed: config.seed + u64::from(offset),
            ..config
        };
        let report = simulation::run(current, trace.as_mut())?;
        println!(
            "seed={} steps={} connections={} effects={} {report:?}",
            current.seed, current.steps, current.connections, current.effects
        );
    }
    trace.flush()
}

fn source_revision() -> String {
    let Ok(output) = Command::new("git").args(["rev-parse", "HEAD"]).output() else {
        return "unknown".into();
    };
    if !output.status.success() {
        return "unknown".into();
    }
    let revision = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let dirty = Command::new("git")
        .args(["status", "--porcelain", "--untracked-files=normal"])
        .output()
        .map_or(true, |status| {
            !status.status.success() || !status.stdout.is_empty()
        });
    format!("{revision}{}", if dirty { "+dirty" } else { "" })
}

fn header(reader: &mut BufReader<File>) -> io::Result<String> {
    let mut line = String::new();
    reader.take(1024).read_line(&mut line)?;
    if !line.ends_with('\n') {
        return Err(io::Error::other("invalid or oversized trace header"));
    }
    Ok(line)
}

fn replay(path: &str) -> io::Result<()> {
    let mut input = BufReader::new(File::open(path)?);
    let source = header(&mut input)?;
    if !source.starts_with("source ") {
        return Err(io::Error::other("missing source revision"));
    }
    let line = header(&mut input)?;
    let fields: Vec<_> = line.split_whitespace().collect();
    if fields.len() != 7
        || fields[0] != "bare-mq-simulation"
        || fields[1] != simulation::VERSION.to_string()
        || fields[2] != simulation::PRNG
    {
        return Err(io::Error::other(
            "unsupported trace format or simulator version",
        ));
    }
    let config = Config {
        seed: fields[3].parse().map_err(io::Error::other)?,
        steps: fields[4].parse().map_err(io::Error::other)?,
        connections: fields[5].parse().map_err(io::Error::other)?,
        effects: fields[6].parse().map_err(io::Error::other)?,
    };
    config.validate()?;
    let mut comparison = Comparison {
        input: BufReader::new(File::open(path)?),
        offset: 0,
    };
    // Preserve recorded provenance; the byte comparison checks behavior of this executable.
    comparison.write_all(source.as_bytes())?;
    let report = simulation::run(config, &mut comparison)?;
    let mut extra = [0];
    if comparison.input.read(&mut extra)? != 0 {
        return Err(io::Error::other("extra trace data"));
    }
    println!(
        "replay matched; recorded {}; current source {}",
        source.trim(),
        source_revision()
    );
    println!("{report:?}");
    Ok(())
}

struct Comparison {
    input: BufReader<File>,
    offset: u64,
}

impl Write for Comparison {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut buffer = [0_u8; 4096];
        for chunk in bytes.chunks(buffer.len()) {
            self.input.read_exact(&mut buffer[..chunk.len()])?;
            if chunk != &buffer[..chunk.len()] {
                return Err(io::Error::other(format!(
                    "trace mismatch near byte {}",
                    self.offset
                )));
            }
            self.offset += chunk.len() as u64;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
