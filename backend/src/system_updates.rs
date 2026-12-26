use crate::state::AppState;
use axum::{
    extract::{Query, State},
    response::IntoResponse,
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

const CACHE_TTL_SECS: u64 = 300; // 5 minutes
const MAX_RETURNED_PACKAGES: usize = 500;
const HOST_OS_RELEASE: &str = "/host/etc/os-release";
const HOST_DPKG_STATUS: &str = "/host/var/lib/dpkg/status";
const HOST_APT_LISTS: &str = "/host/var/lib/apt/lists";
const HOST_REBOOT_REQUIRED: &str = "/host/var/run/reboot-required";
const HOST_UPDATES_SNAPSHOT: &str = "/host/var/log/stackydeck-updates.txt";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostUpdatesFingerprint {
    dpkg_status_mtime: Option<i64>,
    apt_lists_mtime: Option<i64>,
    snapshot_mtime: Option<i64>,
}

static UPDATES_CACHE: OnceLock<Mutex<Option<(Instant, HostUpdatesFingerprint, HostUpdatesResponse)>>> =
    OnceLock::new();

fn cache_lock() -> &'static Mutex<Option<(Instant, HostUpdatesFingerprint, HostUpdatesResponse)>> {
    UPDATES_CACHE.get_or_init(|| Mutex::new(None))
}

#[derive(Deserialize)]
pub struct HostUpdatesQuery {
    pub force: Option<bool>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HostDistroInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub family: String,
    pub package_manager: String,
    pub update_command: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SystemPackageUpdate {
    pub name: String,
    pub current_version: String,
    pub available_version: String,
    pub architecture: Option<String>,
    pub repository: Option<String>,
    pub is_security: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostUpdatesResponse {
    pub available: bool,
    pub source: String,
    pub distro: HostDistroInfo,
    pub total_updates: usize,
    pub security_updates: usize,
    pub reboot_required: bool,
    pub cache_updated_at: Option<i64>,
    pub checked_at: i64,
    pub packages: Vec<SystemPackageUpdate>,
    pub note: Option<String>,
}

fn in_docker() -> bool {
    Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists()
}

fn unquote_env(val: &str) -> String {
    let trimmed = val.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn parse_os_release(content: &str) -> HostDistroInfo {
    let mut id = String::new();
    let mut id_like = String::new();
    let mut name = String::new();
    let mut pretty_name = String::new();
    let mut version_id = String::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let value = unquote_env(v);
        match k.trim() {
            "ID" => id = value.to_ascii_lowercase(),
            "ID_LIKE" => id_like = value.to_ascii_lowercase(),
            "NAME" => name = value,
            "PRETTY_NAME" => pretty_name = value,
            "VERSION_ID" => version_id = value,
            _ => {}
        }
    }

    let display_name = if !pretty_name.is_empty() {
        pretty_name
    } else if !name.is_empty() {
        name
    } else if !id.is_empty() {
        id.clone()
    } else {
        "Linux".to_string()
    };

    classify_distro(&id, &id_like, &display_name, &version_id)
}

pub fn classify_distro(id: &str, id_like: &str, name: &str, version: &str) -> HostDistroInfo {
    let tokens = format!(
        "{} {} {}",
        id.to_ascii_lowercase(),
        id_like.to_ascii_lowercase(),
        name.to_ascii_lowercase()
    );

    let (family, package_manager, update_command) = if has_any_token(
        &tokens,
        &["debian", "ubuntu", "raspbian", "linuxmint", "pop", "kali"],
    ) {
        ("debian", "apt", "sudo apt update && sudo apt upgrade -y")
    } else if has_any_token(
        &tokens,
        &[
            "fedora",
            "rhel",
            "rocky",
            "almalinux",
            "centos",
            "oracle linux",
            "red hat",
            "amzn",
        ],
    ) || id == "ol"
    {
        ("rhel", "dnf", "sudo dnf upgrade -y")
    } else if has_any_token(&tokens, &["alpine"]) {
        ("alpine", "apk", "apk update && apk upgrade")
    } else if has_any_token(&tokens, &["arch", "manjaro", "endeavouros"]) {
        ("arch", "pacman", "sudo pacman -Syu")
    } else if has_any_token(&tokens, &["opensuse", "sles", "suse"]) {
        ("suse", "zypper", "sudo zypper update -y")
    } else {
        ("unknown", "unknown", "")
    };

    HostDistroInfo {
        id: if id.is_empty() {
            family.to_string()
        } else {
            id.to_string()
        },
        name: name.to_string(),
        version: version.to_string(),
        family: family.to_string(),
        package_manager: package_manager.to_string(),
        update_command: update_command.to_string(),
    }
}

fn has_any_token(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

async fn detect_host_distro(state: &AppState) -> HostDistroInfo {
    if let Ok(content) = fs::read_to_string(HOST_OS_RELEASE) {
        return parse_os_release(&content);
    }

    if let Some(snap) = state.latest_metrics.read().await.as_ref() {
        let os_name = snap.host.os.trim();
        if !os_name.is_empty() {
            return classify_distro("", "", os_name, "");
        }
    }

    if !in_docker() {
        if let Ok(content) = fs::read_to_string("/etc/os-release") {
            return parse_os_release(&content);
        }
    }

    classify_distro("unknown", "", "Unknown Linux", "")
}

/// Exact dpkg version comparison following Debian Policy section 5.6.12 (`epoch:upstream-revision`).
pub fn compare_dpkg_versions(a: &str, b: &str) -> Ordering {
    let (ea, ua, ra) = split_dpkg_version(a);
    let (eb, ub, rb) = split_dpkg_version(b);
    ea.cmp(&eb)
        .then_with(|| verrevcmp(ua, ub))
        .then_with(|| verrevcmp(ra, rb))
}

fn split_dpkg_version(v: &str) -> (u64, &str, &str) {
    let trimmed = v.trim();
    let (epoch, rest) = match trimmed.split_once(':') {
        Some((e, r)) => (e.parse::<u64>().unwrap_or(0), r),
        None => (0, trimmed),
    };
    match rest.rsplit_once('-') {
        Some((up, rev)) => (epoch, up, rev),
        None => (epoch, rest, ""),
    }
}

fn dpkg_char_order(c: Option<u8>) -> i32 {
    match c {
        Some(b'~') => -1,
        None => 0,
        Some(b) if b.is_ascii_digit() => 0,
        Some(b) if b.is_ascii_alphabetic() => b as i32,
        Some(b) => (b as i32) + 256,
    }
}

fn verrevcmp(a: &str, b: &str) -> Ordering {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut i = 0usize;
    let mut j = 0usize;

    while i < ab.len() || j < bb.len() {
        while (i < ab.len() && !ab[i].is_ascii_digit())
            || (j < bb.len() && !bb[j].is_ascii_digit())
        {
            let ac = dpkg_char_order(ab.get(i).copied());
            let bc = dpkg_char_order(bb.get(j).copied());
            if ac != bc {
                return ac.cmp(&bc);
            }
            if i < ab.len() && !ab[i].is_ascii_digit() {
                i += 1;
            }
            if j < bb.len() && !bb[j].is_ascii_digit() {
                j += 1;
            }
        }

        while i < ab.len() && ab[i] == b'0' {
            i += 1;
        }
        while j < bb.len() && bb[j] == b'0' {
            j += 1;
        }

        let i_start = i;
        let j_start = j;
        while i < ab.len() && ab[i].is_ascii_digit() {
            i += 1;
        }
        while j < bb.len() && bb[j].is_ascii_digit() {
            j += 1;
        }

        let a_digits = &ab[i_start..i];
        let b_digits = &bb[j_start..j];
        match a_digits.len().cmp(&b_digits.len()) {
            Ordering::Equal => {
                if a_digits != b_digits {
                    return a_digits.cmp(b_digits);
                }
            }
            other => return other,
        }
    }

    Ordering::Equal
}

#[derive(Debug, Clone, Copy, Default)]
struct ReleasePolicy {
    not_automatic: bool,
    but_automatic_upgrades: bool,
}

fn parse_release_policy(path: &Path) -> ReleasePolicy {
    let mut policy = ReleasePolicy::default();
    let Ok(file) = File::open(path) else {
        return policy;
    };
    let reader = BufReader::with_capacity(8 * 1024, file);
    for line in reader.lines().take(128).flatten() {
        let trimmed = line.trim();
        if trimmed.starts_with("MD5Sum:")
            || trimmed.starts_with("SHA1:")
            || trimmed.starts_with("SHA256:")
            || trimmed.starts_with("SHA512:")
            || trimmed.starts_with("-----BEGIN PGP SIGNATURE-----")
        {
            break;
        }
        let Some((key, val)) = trimmed.split_once(':') else {
            continue;
        };
        let key_trimmed = key.trim();
        let val_trimmed = val.trim();
        if key_trimmed.eq_ignore_ascii_case("NotAutomatic") {
            policy.not_automatic = val_trimmed.eq_ignore_ascii_case("yes");
        } else if key_trimmed.eq_ignore_ascii_case("ButAutomaticUpgrades") {
            policy.but_automatic_upgrades = val_trimmed.eq_ignore_ascii_case("yes");
        }
    }
    policy
}

fn load_apt_release_policies(apt_lists_dir: &Path) -> HashMap<String, ReleasePolicy> {
    let mut policies: HashMap<String, ReleasePolicy> = HashMap::new();
    let Ok(entries) = fs::read_dir(apt_lists_dir) else {
        return policies;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let prefix = if let Some(p) = fname.strip_suffix("_InRelease") {
            p
        } else if let Some(p) = fname.strip_suffix("_Release") {
            p
        } else {
            continue;
        };
        let parsed = parse_release_policy(&path);
        let slot = policies.entry(prefix.to_string()).or_default();
        slot.not_automatic |= parsed.not_automatic;
        slot.but_automatic_upgrades |= parsed.but_automatic_upgrades;
    }
    policies
}

fn release_policy_for_packages_file(
    fname: &str,
    policies: &HashMap<String, ReleasePolicy>,
) -> ReleasePolicy {
    let mut best: Option<(usize, ReleasePolicy)> = None;
    for (prefix, policy) in policies {
        let matches_prefix = matches!(
            fname.strip_prefix(prefix.as_str()),
            Some(rest) if rest == "_Packages" || rest.starts_with('_')
        );
        if matches_prefix && best.map_or(true, |(len, _)| prefix.len() > len) {
            best = Some((prefix.len(), *policy));
        }
    }
    if let Some((_, policy)) = best {
        return policy;
    }
    let lower = fname.to_ascii_lowercase();
    if lower.contains("-backports_")
        || lower.contains("-proposed_")
        || lower.contains("_experimental_")
    {
        ReleasePolicy {
            not_automatic: true,
            but_automatic_upgrades: true,
        }
    } else {
        ReleasePolicy::default()
    }
}

fn is_backport_installed_version(ver: &str) -> bool {
    let lower = ver.to_ascii_lowercase();
    lower.contains("~bpo") || lower.contains("backport")
}

struct CandidatePkg {
    version: String,
    arch: String,
    repo: String,
    is_security: bool,
}

fn friendly_apt_repo(filename: &str) -> String {
    let lower = filename.to_ascii_lowercase();
    let stem = filename
        .strip_suffix("_Packages")
        .unwrap_or(filename)
        .replace("dists_", "");
    if lower.contains("debian-security") {
        return "debian-security".to_string();
    }
    if lower.contains("-security") {
        return "security".to_string();
    }
    if lower.contains("download.docker.com") {
        return "docker".to_string();
    }
    let parts: Vec<&str> = stem.split('_').filter(|p| !p.is_empty()).collect();
    if let Some(suite) = parts
        .iter()
        .find(|p| p.contains("-updates") || p.contains("-backports"))
    {
        return (*suite).to_string();
    }
    parts
        .first()
        .map(|s| {
            s.strip_prefix("deb.")
                .or_else(|| s.strip_prefix("archive."))
                .unwrap_or(s)
                .to_string()
        })
        .unwrap_or_else(|| "apt".to_string())
}

fn finalize_updates(
    mut pkgs: Vec<SystemPackageUpdate>,
) -> (Vec<SystemPackageUpdate>, usize, usize) {
    pkgs.sort_by(|a, b| {
        b.is_security
            .cmp(&a.is_security)
            .then_with(|| a.name.cmp(&b.name))
    });
    let total = pkgs.len();
    let security = pkgs.iter().filter(|p| p.is_security).count();
    pkgs.truncate(MAX_RETURNED_PACKAGES);
    (pkgs, total, security)
}

fn file_mtime_epoch(meta: &fs::Metadata) -> Option<i64> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
}

fn path_mtime_epoch(path: &Path) -> Option<i64> {
    fs::metadata(path).ok().and_then(|m| file_mtime_epoch(&m))
}

fn current_updates_fingerprint() -> HostUpdatesFingerprint {
    let dockerized = in_docker();
    let dpkg_path = if Path::new(HOST_DPKG_STATUS).is_file() {
        Path::new(HOST_DPKG_STATUS)
    } else if !dockerized {
        Path::new("/var/lib/dpkg/status")
    } else {
        Path::new(HOST_DPKG_STATUS)
    };
    let lists_path = if Path::new(HOST_APT_LISTS).is_dir() {
        Path::new(HOST_APT_LISTS)
    } else if !dockerized {
        Path::new("/var/lib/apt/lists")
    } else {
        Path::new(HOST_APT_LISTS)
    };
    HostUpdatesFingerprint {
        dpkg_status_mtime: path_mtime_epoch(dpkg_path),
        apt_lists_mtime: path_mtime_epoch(lists_path),
        snapshot_mtime: path_mtime_epoch(Path::new(HOST_UPDATES_SNAPSHOT)),
    }
}

pub fn collect_apt_updates_from_paths(
    dpkg_status_path: &Path,
    apt_lists_dir: &Path,
    reboot_required_path: Option<&Path>,
) -> Result<(Vec<SystemPackageUpdate>, usize, usize, bool, Option<i64>, Option<String>), String> {
    if !dpkg_status_path.is_file() {
        return Err("dpkg status file not found".to_string());
    }
    if !apt_lists_dir.is_dir() {
        return Err("apt lists directory not found".to_string());
    }

    let status_file = File::open(dpkg_status_path).map_err(|e| e.to_string())?;
    let mut reader = BufReader::with_capacity(32 * 1024, status_file);
    let mut line = String::new();

    let mut installed: HashMap<(String, String), String> = HashMap::new();
    let mut installed_by_name: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut cur_pkg = String::new();
    let mut cur_status = String::new();
    let mut cur_arch = String::new();
    let mut cur_ver = String::new();

    let flush_installed = |pkg: &mut String,
                           status: &mut String,
                           arch: &mut String,
                           ver: &mut String,
                           map: &mut HashMap<(String, String), String>,
                           by_name: &mut HashMap<String, Vec<(String, String)>>| {
        if !pkg.is_empty() && !ver.is_empty() && status.as_str() == "install ok installed" {
            let p = std::mem::take(pkg);
            let a = std::mem::take(arch);
            let v = std::mem::take(ver);
            by_name
                .entry(p.clone())
                .or_default()
                .push((a.clone(), v.clone()));
            map.insert((p, a), v);
        } else {
            pkg.clear();
            arch.clear();
            ver.clear();
        }
        status.clear();
    };

    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            flush_installed(
                &mut cur_pkg,
                &mut cur_status,
                &mut cur_arch,
                &mut cur_ver,
                &mut installed,
                &mut installed_by_name,
            );
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            flush_installed(
                &mut cur_pkg,
                &mut cur_status,
                &mut cur_arch,
                &mut cur_ver,
                &mut installed,
                &mut installed_by_name,
            );
            continue;
        }
        if let Some(v) = trimmed.strip_prefix("Package: ") {
            cur_pkg = v.trim().to_string();
        } else if let Some(v) = trimmed.strip_prefix("Status: ") {
            cur_status = v.trim().to_string();
        } else if let Some(v) = trimmed.strip_prefix("Architecture: ") {
            cur_arch = v.trim().to_string();
        } else if let Some(v) = trimmed.strip_prefix("Version: ") {
            cur_ver = v.trim().to_string();
        }
    }

    let release_policies = load_apt_release_policies(apt_lists_dir);
    let mut plain_packages_files = 0usize;
    let mut compressed_packages_files = 0usize;
    let mut newest_mtime: Option<i64> = None;
    let mut candidates: HashMap<(String, String), CandidatePkg> = HashMap::new();
    let mut deferred_phased: HashSet<(String, String)> = HashSet::new();

    let entries = fs::read_dir(apt_lists_dir).map_err(|e| e.to_string())?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if let Some(ts) = file_mtime_epoch(&meta) {
                newest_mtime = Some(newest_mtime.map_or(ts, |m| m.max(ts)));
            }
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.ends_with("_Packages.lz4")
            || fname.ends_with("_Packages.gz")
            || fname.ends_with("_Packages.xz")
        {
            compressed_packages_files += 1;
            continue;
        }
        if !fname.ends_with("_Packages") {
            continue;
        }

        plain_packages_files += 1;
        let policy = release_policy_for_packages_file(fname, &release_policies);
        if policy.not_automatic && !policy.but_automatic_upgrades {
            continue;
        }
        let is_security = fname.to_ascii_lowercase().contains("security");
        let repo = friendly_apt_repo(fname);

        let Ok(f) = File::open(&path) else {
            continue;
        };
        let mut rdr = BufReader::with_capacity(64 * 1024, f);
        let mut pkg = String::new();
        let mut arch = String::new();
        let mut ver = String::new();
        let mut phased: Option<u8> = None;

        let flush_cand = |pkg: &mut String,
                          arch: &mut String,
                          ver: &mut String,
                          phased: &mut Option<u8>,
                          by_name: &HashMap<String, Vec<(String, String)>>,
                          candidates: &mut HashMap<(String, String), CandidatePkg>,
                          deferred_phased: &mut HashSet<(String, String)>| {
            if !pkg.is_empty() && !ver.is_empty() {
                if let Some(entries) = by_name.get(pkg.as_str()) {
                    let matched = entries
                        .iter()
                        .find(|(ia, _)| !arch.is_empty() && ia == arch.as_str())
                        .or_else(|| {
                            entries.iter().find(|(ia, _)| {
                                arch.is_empty()
                                    || ia.is_empty()
                                    || arch.as_str() == "all"
                                    || ia.as_str() == "all"
                            })
                        });
                    if let Some((inst_arch, inst_ver)) = matched {
                        if (!policy.not_automatic || is_backport_installed_version(inst_ver))
                            && compare_dpkg_versions(ver, inst_ver) == Ordering::Greater
                        {
                            let key = (pkg.clone(), inst_arch.clone());
                            if matches!(*phased, Some(pct) if pct < 100) {
                                deferred_phased.insert(key);
                            } else {
                                let replace = match candidates.get(&key) {
                                    None => true,
                                    Some(existing) => {
                                        match compare_dpkg_versions(ver, &existing.version) {
                                            Ordering::Greater => true,
                                            Ordering::Equal => is_security && !existing.is_security,
                                            Ordering::Less => false,
                                        }
                                    }
                                };
                                if replace {
                                    let cand_arch = if arch.is_empty() {
                                        inst_arch.clone()
                                    } else {
                                        std::mem::take(arch)
                                    };
                                    candidates.insert(
                                        key,
                                        CandidatePkg {
                                            version: std::mem::take(ver),
                                            arch: cand_arch,
                                            repo: repo.clone(),
                                            is_security,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
            pkg.clear();
            arch.clear();
            ver.clear();
            *phased = None;
        };

        loop {
            line.clear();
            let Ok(n) = rdr.read_line(&mut line) else {
                break;
            };
            if n == 0 {
                flush_cand(
                    &mut pkg,
                    &mut arch,
                    &mut ver,
                    &mut phased,
                    &installed_by_name,
                    &mut candidates,
                    &mut deferred_phased,
                );
                break;
            }
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
            if trimmed.is_empty() {
                flush_cand(
                    &mut pkg,
                    &mut arch,
                    &mut ver,
                    &mut phased,
                    &installed_by_name,
                    &mut candidates,
                    &mut deferred_phased,
                );
                continue;
            }
            if let Some(v) = trimmed.strip_prefix("Package: ") {
                pkg = v.trim().to_string();
            } else if let Some(v) = trimmed.strip_prefix("Architecture: ") {
                arch = v.trim().to_string();
            } else if let Some(v) = trimmed.strip_prefix("Version: ") {
                ver = v.trim().to_string();
            } else if let Some(v) = trimmed.strip_prefix("Phased-Update-Percentage: ") {
                phased = v.trim().parse::<u8>().ok();
            }
        }
    }

    deferred_phased.retain(|k| !candidates.contains_key(k));

    let note = if plain_packages_files == 0 && compressed_packages_files > 0 {
        Some(
            "APT package lists are compressed (.lz4/.gz/.xz). Run `sudo apt update` with uncompressed lists or provide /var/log/stackydeck-updates.txt."
                .to_string(),
        )
    } else if plain_packages_files == 0 {
        Some("APT cache appears empty. Run `sudo apt update` on the host to refresh available updates.".to_string())
    } else if !deferred_phased.is_empty() {
        Some(format!(
            "{} phased update(s) currently deferred by APT phasing.",
            deferred_phased.len()
        ))
    } else {
        None
    };

    let raw_updates: Vec<SystemPackageUpdate> = candidates
        .into_iter()
        .filter_map(|((name, inst_arch), cand)| {
            let current_version = installed.get(&(name.clone(), inst_arch))?.clone();
            Some(SystemPackageUpdate {
                name,
                current_version,
                available_version: cand.version,
                architecture: if cand.arch.is_empty() {
                    None
                } else {
                    Some(cand.arch)
                },
                repository: Some(cand.repo),
                is_security: cand.is_security,
            })
        })
        .collect();

    let (packages, total, security) = finalize_updates(raw_updates);
    let reboot_required = reboot_required_path.map(Path::exists).unwrap_or(false);

    Ok((packages, total, security, reboot_required, newest_mtime, note))
}

/// Parses `apt list --upgradable` output.
pub fn parse_apt_list_upgradable(text: &str) -> Vec<SystemPackageUpdate> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Listing")
            || trimmed.starts_with("WARNING:")
            || !trimmed.contains("[upgradable from:")
        {
            continue;
        }
        let Some((pkg_part, rest)) = trimmed.split_once('/') else {
            continue;
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let suite = parts[0];
        let new_ver = parts[1];
        let arch = parts[2];
        let old_ver = trimmed
            .split("[upgradable from:")
            .nth(1)
            .map(|s| s.trim().trim_end_matches(']').trim())
            .unwrap_or("");
        if pkg_part.is_empty() || new_ver.is_empty() {
            continue;
        }
        out.push(SystemPackageUpdate {
            name: pkg_part.trim().to_string(),
            current_version: old_ver.to_string(),
            available_version: new_ver.to_string(),
            architecture: Some(arch.to_string()),
            repository: Some(suite.to_string()),
            is_security: suite.to_ascii_lowercase().contains("security"),
        });
    }
    out
}

/// Parses `dnf check-update` / `yum check-update` output.
pub fn parse_dnf_check_update(text: &str) -> Vec<SystemPackageUpdate> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Last metadata")
            || trimmed.starts_with("Obsoleting")
            || trimmed.starts_with("Security:")
        {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let (name, arch) = match parts[0].rsplit_once('.') {
            Some((n, a)) => (n, Some(a.to_string())),
            None => (parts[0], None),
        };
        let new_ver = parts[1];
        let repo = parts[2];
        out.push(SystemPackageUpdate {
            name: name.to_string(),
            current_version: String::new(),
            available_version: new_ver.to_string(),
            architecture: arch,
            repository: Some(repo.to_string()),
            is_security: repo.to_ascii_lowercase().contains("security"),
        });
    }
    out
}

/// Parses `apk list --upgradable` output.
pub fn parse_apk_list_upgradable(text: &str) -> Vec<SystemPackageUpdate> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.contains("[upgradable from:") {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let nv = parts[0];
        let arch = parts.get(1).copied().map(str::to_string);
        let old_nv = trimmed
            .split("[upgradable from:")
            .nth(1)
            .map(|s| s.trim().trim_end_matches(']').trim())
            .unwrap_or("");
        let (name, new_ver) = split_apk_pkg_version(nv);
        let (_, old_ver) = split_apk_pkg_version(old_nv);
        let repo = parts
            .iter()
            .find(|p| p.starts_with('{') && p.ends_with('}'))
            .map(|p| p.trim_matches(&['{', '}'][..]).to_string());
        out.push(SystemPackageUpdate {
            name: name.to_string(),
            current_version: old_ver.to_string(),
            available_version: new_ver.to_string(),
            architecture: arch,
            repository: repo,
            is_security: trimmed.to_ascii_lowercase().contains("security"),
        });
    }
    out
}

fn split_apk_pkg_version(nv: &str) -> (&str, &str) {
    let bytes = nv.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == b'-' && bytes[i + 1].is_ascii_digit() {
            return (&nv[..i], &nv[i + 1..]);
        }
    }
    (nv, "")
}

/// Parses `pacman -Qu` output (`pkg old_ver -> new_ver`).
pub fn parse_pacman_qu(text: &str) -> Vec<SystemPackageUpdate> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 4 && parts[2] == "->" {
            out.push(SystemPackageUpdate {
                name: parts[0].to_string(),
                current_version: parts[1].to_string(),
                available_version: parts[3].to_string(),
                architecture: None,
                repository: None,
                is_security: false,
            });
        }
    }
    out
}

/// Parses `zypper list-updates` table output (`v | repo | name | current | available | arch`).
pub fn parse_zypper_list_updates(text: &str) -> Vec<SystemPackageUpdate> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.contains('|') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').map(str::trim).collect();
        if cols.len() >= 6 && (cols[0] == "v" || cols[0] == "V") {
            let repo = cols[1];
            out.push(SystemPackageUpdate {
                name: cols[2].to_string(),
                current_version: cols[3].to_string(),
                available_version: cols[4].to_string(),
                architecture: Some(cols[5].to_string()),
                repository: Some(repo.to_string()),
                is_security: repo.to_ascii_lowercase().contains("security"),
            });
        }
    }
    out
}

fn parse_by_family(family: &str, text: &str) -> Vec<SystemPackageUpdate> {
    match family {
        "debian" => parse_apt_list_upgradable(text),
        "rhel" => parse_dnf_check_update(text),
        "alpine" => parse_apk_list_upgradable(text),
        "arch" => parse_pacman_qu(text),
        "suse" => parse_zypper_list_updates(text),
        _ => Vec::new(),
    }
}

async fn run_native_updates_command(family: &str) -> Option<String> {
    let (bin, args): (&str, &[&str]) = match family {
        "debian" => ("apt", &["list", "--upgradable"]),
        "rhel" => ("dnf", &["-q", "--cacheonly", "check-update"]),
        "alpine" => ("apk", &["list", "--upgradable"]),
        "arch" => ("pacman", &["-Qu"]),
        "suse" => (
            "zypper",
            &["--non-interactive", "--no-refresh", "list-updates"],
        ),
        _ => return None,
    };

    let fut = tokio::process::Command::new(bin).args(args).output();
    let out = tokio::time::timeout(Duration::from_secs(15), fut)
        .await
        .ok()?
        .ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if stdout.trim().is_empty() && !out.status.success() {
        return None;
    }
    Some(stdout)
}

async fn collect_host_updates(state: &AppState) -> HostUpdatesResponse {
    let checked_at = Utc::now().timestamp();
    let distro = detect_host_distro(state).await;
    let dockerized = in_docker();

    // 1. Optional host snapshot file inside already-mounted /var/log:/host/var/log:ro
    let snapshot_path = Path::new(HOST_UPDATES_SNAPSHOT);
    if snapshot_path.is_file() {
        if let Ok(content) = fs::read_to_string(snapshot_path) {
            let cache_updated_at = fs::metadata(snapshot_path)
                .ok()
                .and_then(|m| file_mtime_epoch(&m));
            let raw = parse_by_family(&distro.family, &content);
            let (packages, total_updates, security_updates) = finalize_updates(raw);
            let reboot_path = if dockerized {
                Path::new(HOST_REBOOT_REQUIRED)
            } else {
                Path::new("/var/run/reboot-required")
            };
            return HostUpdatesResponse {
                available: true,
                source: "snapshot".to_string(),
                distro,
                total_updates,
                security_updates,
                reboot_required: reboot_path.exists(),
                cache_updated_at,
                checked_at,
                packages,
                note: None,
            };
        }
    }

    // 2. Pure-Rust APT scanner (zero subprocesses, low memory) for Debian/Ubuntu
    if distro.family == "debian" || Path::new(HOST_DPKG_STATUS).is_file() {
        let dpkg_path: PathBuf = if Path::new(HOST_DPKG_STATUS).is_file() {
            PathBuf::from(HOST_DPKG_STATUS)
        } else if !dockerized {
            PathBuf::from("/var/lib/dpkg/status")
        } else {
            PathBuf::from(HOST_DPKG_STATUS)
        };
        let lists_path: PathBuf = if Path::new(HOST_APT_LISTS).is_dir() {
            PathBuf::from(HOST_APT_LISTS)
        } else if !dockerized {
            PathBuf::from("/var/lib/apt/lists")
        } else {
            PathBuf::from(HOST_APT_LISTS)
        };
        let reboot_path = if dockerized {
            PathBuf::from(HOST_REBOOT_REQUIRED)
        } else {
            PathBuf::from("/var/run/reboot-required")
        };

        if dpkg_path.is_file() && lists_path.is_dir() {
            let res = tokio::task::spawn_blocking(move || {
                collect_apt_updates_from_paths(&dpkg_path, &lists_path, Some(&reboot_path))
            })
            .await;

            if let Ok(Ok((packages, total_updates, security_updates, reboot_required, cache_ts, note))) =
                res
            {
                return HostUpdatesResponse {
                    available: true,
                    source: "apt-cache".to_string(),
                    distro,
                    total_updates,
                    security_updates,
                    reboot_required,
                    cache_updated_at: cache_ts,
                    checked_at,
                    packages,
                    note,
                };
            }
        }
    }

    // 3. Native CLI fallback when running directly on the host (non-Docker)
    if !dockerized {
        if let Some(output) = run_native_updates_command(&distro.family).await {
            let raw = parse_by_family(&distro.family, &output);
            let (packages, total_updates, security_updates) = finalize_updates(raw);
            return HostUpdatesResponse {
                available: true,
                source: distro.package_manager.clone(),
                distro,
                total_updates,
                security_updates,
                reboot_required: Path::new("/var/run/reboot-required").exists(),
                cache_updated_at: Some(checked_at),
                checked_at,
                packages,
                note: None,
            };
        }
    }

    let note = if distro.family == "debian" {
        "Mount /etc/os-release, /var/lib/dpkg, and /var/lib/apt/lists (read-only) in docker-compose.yml and restart StackyDeck to list available APT updates.".to_string()
    } else if distro.package_manager != "unknown" {
        format!(
            "For {} hosts running inside Docker, write the output of your package check command to /var/log/stackydeck-updates.txt via cron to display available updates here.",
            distro.name
        )
    } else {
        "Unable to detect host distribution package manager. Mount /etc/os-release (read-only) or provide /var/log/stackydeck-updates.txt.".to_string()
    };

    HostUpdatesResponse {
        available: false,
        source: "unavailable".to_string(),
        distro,
        total_updates: 0,
        security_updates: 0,
        reboot_required: false,
        cache_updated_at: None,
        checked_at,
        packages: Vec::new(),
        note: Some(note),
    }
}

pub async fn get_host_updates(
    State(state): State<AppState>,
    Query(query): Query<HostUpdatesQuery>,
) -> impl IntoResponse {
    let force = query.force.unwrap_or(false);
    let fp = current_updates_fingerprint();
    if !force {
        if let Ok(guard) = cache_lock().lock() {
            if let Some((ts, cached_fp, ref cached)) = *guard {
                if ts.elapsed() < Duration::from_secs(CACHE_TTL_SECS) && cached_fp == fp {
                    return (
                        [(axum::http::header::CACHE_CONTROL, "no-store")],
                        Json(cached.clone()),
                    );
                }
            }
        }
    }

    let fresh = collect_host_updates(&state).await;
    if let Ok(mut guard) = cache_lock().lock() {
        *guard = Some((Instant::now(), fp, fresh.clone()));
    }
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(fresh),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_dpkg_versions_per_spec() {
        assert_eq!(compare_dpkg_versions("1.0", "1.0"), Ordering::Equal);
        assert_eq!(compare_dpkg_versions("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(compare_dpkg_versions("1.0~beta1", "1.0~rc1"), Ordering::Less);
        assert_eq!(compare_dpkg_versions("1:1.0", "2.0"), Ordering::Greater);
        assert_eq!(compare_dpkg_versions("1.2", "1.10"), Ordering::Less);
        assert_eq!(compare_dpkg_versions("1.0-1", "1.0-2"), Ordering::Less);
        assert_eq!(compare_dpkg_versions("1.0-1+deb12u1", "1.0-1+deb12u2"), Ordering::Less);
        assert_eq!(
            compare_dpkg_versions("3.0.15-1~deb12u1", "3.0.15-1~deb12u2"),
            Ordering::Less
        );
        assert_eq!(compare_dpkg_versions("0:01.00", "1.0"), Ordering::Equal);
        assert_eq!(compare_dpkg_versions("1.0-a1", "1.0-1"), Ordering::Greater);
        assert_eq!(compare_dpkg_versions("1.0-0", "1.0"), Ordering::Equal);
    }

    #[test]
    fn parses_os_release_and_classifies_distros() {
        let debian = parse_os_release(
            "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n",
        );
        assert_eq!(debian.family, "debian");
        assert_eq!(debian.package_manager, "apt");
        assert_eq!(debian.version, "12");

        let ubuntu = parse_os_release(
            "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n",
        );
        assert_eq!(ubuntu.family, "debian");
        assert_eq!(ubuntu.package_manager, "apt");

        let rocky = parse_os_release(
            "PRETTY_NAME=\"Rocky Linux 9.4\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n",
        );
        assert_eq!(rocky.family, "rhel");
        assert_eq!(rocky.package_manager, "dnf");

        let alpine = parse_os_release("NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.21.0\n");
        assert_eq!(alpine.family, "alpine");
        assert_eq!(alpine.package_manager, "apk");

        let arch = parse_os_release("PRETTY_NAME=\"Arch Linux\"\nID=arch\n");
        assert_eq!(arch.family, "arch");
        assert_eq!(arch.package_manager, "pacman");

        let suse = parse_os_release("PRETTY_NAME=\"openSUSE Tumbleweed\"\nID=\"opensuse-tumbleweed\"\n");
        assert_eq!(suse.family, "suse");
        assert_eq!(suse.package_manager, "zypper");
    }

    #[test]
    fn collects_apt_updates_from_temp_dpkg_and_lists() {
        let dir = std::env::temp_dir().join(format!(
            "stackydeck_apt_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let lists = dir.join("lists");
        fs::create_dir_all(&lists).unwrap();

        let status = dir.join("status");
        fs::write(
            &status,
            "\
Package: openssl
Status: install ok installed
Architecture: amd64
Version: 3.0.14-1~deb12u1

Package: curl
Status: install ok installed
Architecture: amd64
Version: 7.88.1-10+deb12u6

Package: held-pkg
Status: hold ok installed
Architecture: amd64
Version: 1.0.0

Package: upto-date
Status: install ok installed
Architecture: all
Version: 2.0.0
",
        )
        .unwrap();

        fs::write(
            lists.join("security.debian.org_debian-security_dists_bookworm-security_main_binary-amd64_Packages"),
            "\
Package: openssl
Architecture: amd64
Version: 3.0.15-1~deb12u1
",
        )
        .unwrap();

        fs::write(
            lists.join("deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages"),
            "\
Package: curl
Architecture: amd64
Version: 7.88.1-10+deb12u8

Package: held-pkg
Architecture: amd64
Version: 2.0.0

Package: upto-date
Architecture: all
Version: 2.0.0
",
        )
        .unwrap();

        let (pkgs, total, security, reboot, _mtime, note) =
            collect_apt_updates_from_paths(&status, &lists, None).unwrap();
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(total, 2);
        assert_eq!(security, 1);
        assert!(!reboot);
        assert!(note.is_none());
        assert_eq!(pkgs[0].name, "openssl");
        assert!(pkgs[0].is_security);
        assert_eq!(pkgs[0].repository.as_deref(), Some("debian-security"));
        assert_eq!(pkgs[1].name, "curl");
        assert!(!pkgs[1].is_security);
    }

    #[test]
    fn parses_multi_distro_cli_outputs() {
        let apt = parse_apt_list_upgradable(
            "Listing... Done\nopenssl/bookworm-security 3.0.15-1 amd64 [upgradable from: 3.0.14-1]\n",
        );
        assert_eq!(apt.len(), 1);
        assert_eq!(apt[0].name, "openssl");
        assert!(apt[0].is_security);
        assert_eq!(apt[0].current_version, "3.0.14-1");
        assert_eq!(apt[0].available_version, "3.0.15-1");

        let dnf = parse_dnf_check_update("curl.x86_64   7.76.1-29.el9   baseos\n");
        assert_eq!(dnf.len(), 1);
        assert_eq!(dnf[0].name, "curl");
        assert_eq!(dnf[0].architecture.as_deref(), Some("x86_64"));
        assert_eq!(dnf[0].repository.as_deref(), Some("baseos"));

        let apk = parse_apk_list_upgradable(
            "busybox-1.36.1-r29 x86_64 {busybox} (GPL-2.0-only) [upgradable from: busybox-1.36.1-r28]\n",
        );
        assert_eq!(apk.len(), 1);
        assert_eq!(apk[0].name, "busybox");
        assert_eq!(apk[0].current_version, "1.36.1-r28");
        assert_eq!(apk[0].available_version, "1.36.1-r29");

        let pacman = parse_pacman_qu("linux 6.12.1-arch1-1 -> 6.12.4-arch1-1\n");
        assert_eq!(pacman.len(), 1);
        assert_eq!(pacman[0].name, "linux");
        assert_eq!(pacman[0].current_version, "6.12.1-arch1-1");
        assert_eq!(pacman[0].available_version, "6.12.4-arch1-1");

        let zypper = parse_zypper_list_updates(
            "v | repo-oss | curl | 8.0.1-1 | 8.1.0-1 | x86_64\n",
        );
        assert_eq!(zypper.len(), 1);
        assert_eq!(zypper[0].name, "curl");
        assert_eq!(zypper[0].current_version, "8.0.1-1");
        assert_eq!(zypper[0].available_version, "8.1.0-1");
    }

    #[test]
    fn ignores_not_automatic_backports_and_phased_updates() {
        let dir = std::env::temp_dir().join(format!(
            "stackydeck_apt_policy_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let lists = dir.join("lists");
        fs::create_dir_all(&lists).unwrap();

        let status = dir.join("status");
        fs::write(
            &status,
            "\
Package: curl
Status: install ok installed
Architecture: amd64
Version: 7.88.1-10+deb12u8

Package: git
Status: install ok installed
Architecture: amd64
Version: 1:2.45.0-1~bpo12+1

Package: ubuntu-pkg
Status: install ok installed
Architecture: amd64
Version: 1.0-1

Package: libc6
Status: install ok installed
Architecture: amd64
Version: 2.36-9+deb12u8

Package: libc6
Status: install ok installed
Architecture: i386
Version: 2.36-9+deb12u7
",
        )
        .unwrap();

        fs::write(
            lists.join("deb.debian.org_debian_dists_bookworm-backports_InRelease"),
            "\
Origin: Debian Backports
NotAutomatic: yes
ButAutomaticUpgrades: yes
SHA256:
 deadbeef 1 main/binary-amd64/Packages
",
        )
        .unwrap();

        fs::write(
            lists.join("deb.debian.org_debian_dists_bookworm-backports_main_binary-amd64_Packages"),
            "\
Package: curl
Architecture: amd64
Version: 8.10.0-1~bpo12+1

Package: git
Architecture: amd64
Version: 1:2.47.0-1~bpo12+1
",
        )
        .unwrap();

        fs::write(
            lists.join("deb.debian.org_debian_dists_experimental_InRelease"),
            "\
Origin: Debian
NotAutomatic: yes
SHA256:
 deadbeef 1 main/binary-amd64/Packages
",
        )
        .unwrap();

        fs::write(
            lists.join("deb.debian.org_debian_dists_experimental_main_binary-amd64_Packages"),
            "\
Package: curl
Architecture: amd64
Version: 9.0.0-1
",
        )
        .unwrap();

        fs::write(
            lists.join("archive.ubuntu.com_ubuntu_dists_noble-updates_main_binary-amd64_Packages"),
            "\
Package: ubuntu-pkg
Architecture: amd64
Version: 1.0-2
Phased-Update-Percentage: 20

Package: libc6
Architecture: amd64
Version: 2.36-9+deb12u8
",
        )
        .unwrap();

        fs::write(
            lists.join("deb.debian.org_debian_dists_bookworm_main_binary-i386_Packages"),
            "\
Package: libc6
Architecture: i386
Version: 2.36-9+deb12u8
",
        )
        .unwrap();

        let (pkgs, total, security, _reboot, _mtime, note) =
            collect_apt_updates_from_paths(&status, &lists, None).unwrap();
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(total, 2);
        assert_eq!(security, 0);
        assert_eq!(pkgs[0].name, "git");
        assert_eq!(pkgs[0].available_version, "1:2.47.0-1~bpo12+1");
        assert_eq!(pkgs[1].name, "libc6");
        assert_eq!(pkgs[1].architecture.as_deref(), Some("i386"));
        assert_eq!(pkgs[1].current_version, "2.36-9+deb12u7");
        assert_eq!(pkgs[1].available_version, "2.36-9+deb12u8");
        assert_eq!(
            note.as_deref(),
            Some("1 phased update(s) currently deferred by APT phasing.")
        );
    }
}
