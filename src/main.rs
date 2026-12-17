use agent_delegation::{BoundaryService, CommandPolicyAdapter, HostSigner, HostVerifier, Receipt};
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

type CliResult<T> = Result<T, String>;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> CliResult<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(command) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(());
    };
    match command {
        "public-key" => public_key(&args[1..]),
        "make-grant" => make_grant(&args[1..]),
        "approve" => approve(&args[1..]),
        "check" => check(&args[1..]),
        "revoke-grant" => revoke_grant(&args[1..]),
        "set-epoch" => set_epoch(&args[1..]),
        "verify-receipt" => verify_receipt(&args[1..]),
        "help" | "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        _ => Err(format!("unknown command `{command}`; run `help`")),
    }
}

fn public_key(args: &[String]) -> CliResult<()> {
    let options = parse_options(args)?;
    let key = option(&options, "--key")?;
    println!("{}", load_signer(key)?.public_hex());
    Ok(())
}

fn make_grant(args: &[String]) -> CliResult<()> {
    let options = parse_options(args)?;
    let request: agent_delegation::GrantRequest = read_json(option(&options, "--request")?)?;
    let now = optional_now(&options)?;
    let grant = request.into_grant(now).map_err(|error| error.to_owned())?;
    write_json(option(&options, "--output")?, &grant)
}

fn approve(args: &[String]) -> CliResult<()> {
    let options = parse_options(args)?;
    let grant = read_json(option(&options, "--grant")?)?;
    let mut service = BoundaryService::open(
        option(&options, "--state")?,
        load_signer(option(&options, "--key")?)?,
    )
    .map_err(|error| error.to_string())?;
    let evidence = service
        .approve(grant, optional_now(&options)?)
        .map_err(|error| error.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&evidence).map_err(|error| error.to_string())?
    );
    Ok(())
}

fn check(args: &[String]) -> CliResult<()> {
    let options = parse_options(args)?;
    let signer = load_signer(option(&options, "--key")?)?;
    let mut service = BoundaryService::open(option(&options, "--state")?, signer)
        .map_err(|error| error.to_string())?;
    if let Some(program) = options.get("--policy-program") {
        let policy_args = values(&options, "--policy-arg");
        service = service.with_policy(Box::new(CommandPolicyAdapter::new(
            program.clone(),
            policy_args,
        )));
    }
    let decision = service
        .authorize(
            option(&options, "--grant-id")?,
            &read_json(option(&options, "--principal")?)?,
            &read_json(option(&options, "--agent")?)?,
            &read_json(option(&options, "--invocation")?)?,
            optional_now(&options)?,
        )
        .map_err(|error| error.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&decision).map_err(|error| error.to_string())?
    );
    Ok(())
}

fn revoke_grant(args: &[String]) -> CliResult<()> {
    let options = parse_options(args)?;
    let mut service = BoundaryService::open(
        option(&options, "--state")?,
        load_signer(option(&options, "--key")?)?,
    )
    .map_err(|error| error.to_string())?;
    service
        .revoke_grant(option(&options, "--grant-id")?)
        .map_err(|error| error.to_string())
}

fn set_epoch(args: &[String]) -> CliResult<()> {
    let options = parse_options(args)?;
    let mut service = BoundaryService::open(
        option(&options, "--state")?,
        load_signer(option(&options, "--key")?)?,
    )
    .map_err(|error| error.to_string())?;
    service
        .advance_revocation_epoch(parse_u64(option(&options, "--epoch")?)?)
        .map_err(|error| error.to_string())
}

fn verify_receipt(args: &[String]) -> CliResult<()> {
    let options = parse_options(args)?;
    let key =
        fs::read_to_string(option(&options, "--public-key")?).map_err(|error| error.to_string())?;
    let verifier = HostVerifier::from_hex(key.trim()).map_err(|error| error.to_string())?;
    let receipt: Receipt = read_json(option(&options, "--receipt")?)?;
    let payload = receipt
        .signing_payload()
        .map_err(|error| error.to_string())?;
    verifier
        .verify(&payload, &receipt.signature)
        .map_err(|error| format!("{error}"))?;
    println!("valid");
    Ok(())
}

fn parse_options(args: &[String]) -> CliResult<std::collections::HashMap<String, String>> {
    let mut options = std::collections::HashMap::new();
    let mut index = 0;
    while index < args.len() {
        let name = &args[index];
        if !name.starts_with("--") {
            return Err(format!("unexpected argument `{name}`"));
        }
        if index + 1 >= args.len() {
            return Err(format!("missing value for `{name}`"));
        }
        if name == "--policy-arg" {
            options.insert(
                format!("{name}:{}", values(&options, name).len()),
                args[index + 1].clone(),
            );
        } else {
            options.insert(name.clone(), args[index + 1].clone());
        }
        index += 2;
    }
    Ok(options)
}

fn values(options: &std::collections::HashMap<String, String>, name: &str) -> Vec<String> {
    let mut values: Vec<(usize, String)> = options
        .iter()
        .filter_map(|(key, value)| {
            key.strip_prefix(&format!("{name}:"))
                .and_then(|index| index.parse().ok())
                .map(|index| (index, value.clone()))
        })
        .collect();
    values.sort_by_key(|(index, _)| *index);
    values.into_iter().map(|(_, value)| value).collect()
}

fn option<'a>(
    options: &'a std::collections::HashMap<String, String>,
    name: &str,
) -> CliResult<&'a str> {
    options
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required option `{name}`"))
}

fn load_signer(path: &str) -> CliResult<HostSigner> {
    let value = fs::read_to_string(path).map_err(|error| error.to_string())?;
    HostSigner::from_hex(value.trim()).map_err(|error| format!("{path}: {error}"))
}

fn read_json<T: serde::de::DeserializeOwned>(path: &str) -> CliResult<T> {
    let bytes = fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    serde_json::from_slice(&bytes).map_err(|error| format!("{path}: {error}"))
}

fn write_json<T: serde::Serialize>(path: &str, value: &T) -> CliResult<()> {
    let parent = Path::new(path).parent();
    if let Some(parent) = parent
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let output = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
    fs::write(path, output).map_err(|error| error.to_string())
}

fn optional_now(options: &std::collections::HashMap<String, String>) -> CliResult<u64> {
    options
        .get("--now")
        .map_or_else(now, |value| parse_u64(value))
}

fn parse_u64(value: &str) -> CliResult<u64> {
    value
        .parse()
        .map_err(|_| format!("invalid unsigned integer `{value}`"))
}

fn now() -> CliResult<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| error.to_string())
}

fn print_usage() {
    println!(
        "agent-delegation <command>\n\n\
commands:\n\
  public-key --key FILE\n\
  make-grant --request FILE --output FILE [--now SECONDS]\n\
  approve --state FILE --key FILE --grant FILE [--now SECONDS]\n\
  check --state FILE --key FILE --grant-id ID --principal FILE --agent FILE --invocation FILE [--policy-program FILE] [--policy-arg VALUE] [--now SECONDS]\n\
  revoke-grant --state FILE --key FILE --grant-id ID\n\
  set-epoch --state FILE --key FILE --epoch INTEGER\n\
  verify-receipt --receipt FILE --public-key FILE\n\n\
All FILE JSON inputs use the SDK's serialized types. Policy commands receive JSON on stdin and must emit {{\"allowed\":true}}."
    );
}
