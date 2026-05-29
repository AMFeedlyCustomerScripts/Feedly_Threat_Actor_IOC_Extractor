#!/usr/bin/env python3
"""
Feedly Threat Actor IOC Extractor

Two-step workflow:
  1. Resolve a threat actor name to its Feedly NLP entity ID via autocomplete
     search  (GET /v3/search/entities).
  2. Fetch all associated IOCs (IP addresses, domains, file hashes, URLs) from
     the threat actor relationships endpoint
     (GET /v3/ml/relationships/actor/{id}).

Usage:
    # Search by name (interactive selection when multiple actors match)
    python feedly_threat_actor_ioc.py --actor "Lazarus Group"

    # Provide a known entity ID to skip the search step
    python feedly_threat_actor_ioc.py --actor-id "nlp/f/entity/gz:ta:68391641-859f-4a9a-9a1e-3e5cf71ec376"

    # Restrict the time window
    python feedly_threat_actor_ioc.py --actor "APT28" --interval LAST_30_DAYS

    # Filter by IOC type
    python feedly_threat_actor_ioc.py --actor "Lazarus" --type ip
    python feedly_threat_actor_ioc.py --actor "Lazarus" --type domain,hash

    # Save output in different formats
    python feedly_threat_actor_ioc.py --actor "Lazarus" --output iocs.json --format json
    python feedly_threat_actor_ioc.py --actor "Lazarus" --output iocs.csv  --format csv
    python feedly_threat_actor_ioc.py --actor "Lazarus" --output iocs.txt  --format txt

© 2025 Feedly, Inc. All rights reserved.

DISCLAIMERS. THE API SCRIPTS ARE PROVIDED "AS IS" FOR YOUR INTERNAL BUSINESS
USE ONLY. THE ENTIRE RISK AS TO THE QUALITY AND PERFORMANCE OF THE API SCRIPTS
IS WITH YOU. YOU AGREE THAT YOUR USE OF THE API SCRIPTS WILL BE AT YOUR SOLE
RISK. TO THE FULLEST EXTENT PERMITTED BY LAW, FEEDLY DISCLAIMS ALL WARRANTIES,
EXPRESS OR IMPLIED, IN CONNECTION WITH THE API SCRIPTS AND YOUR USE THEREOF,
INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE, AND NON-INFRINGEMENT. FEEDLY MAKES NO
WARRANTIES OR REPRESENTATIONS ABOUT THE ACCURACY OR COMPLETENESS OF THE API
SCRIPTS AND NO REPRESENTATIONS THAT THE API SCRIPTS ARE NOT OTHERWISE
ENCUMBERED BY ANY THIRD PARTY LICENSE, INCLUDING ANY OPEN-SOURCE LICENSE.
FEEDLY ASSUMES NO LIABILITY OR RESPONSIBILITY FOR ANY: (1) ERRORS, MISTAKES,
OR INACCURACIES; (2) PERSONAL INJURY OR PROPERTY DAMAGE, OF ANY NATURE
WHATSOEVER, RESULTING FROM YOUR USE OF THE API SCRIPTS; (3) ANY UNAUTHORIZED
ACCESS TO OR USE OF API SCRIPTS; (4) ANY INTERRUPTION OR CESSATION OF
TRANSMISSION TO OR FROM THE API SCRIPTS; (5) ANY BUGS, VIRUSES, TROJAN HORSES,
OR THE LIKE WHICH MAY BE TRANSMITTED TO OR THROUGH THE API SCRIPTS BY ANY
THIRD PARTY; OR (6) ANY ERRORS OR OMISSIONS IN API SCRIPTS OR FOR ANY LOSS
OR DAMAGE OF ANY KIND INCURRED AS A RESULT OF THE USE OF THE API SCRIPTS.

LIMITATION OF LIABILITY. IN NO EVENT SHALL FEEDLY BE LIABLE FOR ANY DAMAGES.
FURTHER, IN NO EVENT SHALL FEEDLY BE LIABLE FOR ANY CONSEQUENTIAL, INCIDENTAL
OR INDIRECT DAMAGES, INCLUDING, WITHOUT LIMITATION, ANY LOSS OF DATA, OR LOSS
OF PROFITS OR LOST SAVINGS, ARISING OUT OF USE OF OR INABILITY TO USE THE
LICENSED PRODUCT, EVEN IF FEEDLY HAS BEEN ADVISED OF THE POSSIBILITY OF SUCH
DAMAGES, OR FOR ANY CLAIM BY ANY THIRD PARTY.

YOU ACKNOWLEDGE THAT YOU HAVE READ AND UNDERSTAND THESE TERMS AND AGREE TO BE
BOUND BY THEM. YOU FURTHER AGREE THAT THESE TERMS ARE THE COMPLETE AND
EXCLUSIVE STATEMENT OF THE AGREEMENT BETWEEN YOU AND FEEDLY FOR THE USE OF THE
API SCRIPTS, AND THESE TERMS SUPERSEDE ANY PRIOR AGREEMENT, ORAL OR WRITTEN,
AND ANY OTHER COMMUNICATIONS RELATING TO THE SUBJECT MATTER HEREOF.
"""

import argparse
import csv
import io
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import quote

try:
    import requests
except ImportError:
    print("Error: 'requests' library is required. Install with: pip install requests")
    sys.exit(1)

try:
    import yaml
except ImportError:
    yaml = None


# =============================================================================
# CONFIGURATION
# =============================================================================

def load_api_key() -> str:
    """Load API key from FEEDLY_API_KEY env var or a local .env file."""
    api_key = os.environ.get("FEEDLY_API_KEY")
    if api_key:
        return api_key

    env_locations = [
        os.path.join(os.getcwd(), ".env"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"),
    ]
    for env_path in env_locations:
        if os.path.exists(env_path):
            try:
                with open(env_path) as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("FEEDLY_API_KEY=") and not line.startswith("#"):
                            key = line.split("=", 1)[1].strip().strip('"').strip("'")
                            if key:
                                return key
            except Exception:
                pass

    return "APIKEYHERE"


def load_config(path: Optional[str] = None) -> Dict:
    """
    Load optional YAML config file.  Searches for config.yaml in the current
    directory and the script directory when no path is given.
    Returns an empty dict if yaml is unavailable or no file is found.
    """
    if yaml is None:
        return {}

    search = []
    if path:
        search = [path]
    else:
        search = [
            os.path.join(os.getcwd(), "config.yaml"),
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.yaml"),
        ]

    for cfg_path in search:
        if os.path.exists(cfg_path):
            try:
                with open(cfg_path) as f:
                    data = yaml.safe_load(f)
                    return data if isinstance(data, dict) else {}
            except Exception as exc:
                print(f"WARNING: Could not parse {cfg_path}: {exc}", file=sys.stderr)
    return {}


API_KEY = load_api_key()

BASE_URL = "https://api.feedly.com"
SEARCH_ENDPOINT = "/v3/search/entities"
RELATIONSHIPS_ENDPOINT = "/v3/ml/relationships/actor/{actor_id}"

VALID_INTERVALS = [
    "LAST_7_DAYS",
    "LAST_30_DAYS",
    "LAST_3_MONTHS",
    "LAST_6_MONTHS",
    "LAST_1_YEAR",
    "FOREVER",
]

MAX_RETRIES = 3
RETRY_DELAY = 2
RATE_LIMIT_DELAY = 1

# Regex patterns for IOC classification
_RE_IPV4 = re.compile(
    r"^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$"
)
_RE_IPV6 = re.compile(
    r"^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(/\d{1,3})?$"
)
_RE_MD5 = re.compile(r"^[0-9a-fA-F]{32}$")
_RE_SHA1 = re.compile(r"^[0-9a-fA-F]{40}$")
_RE_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_RE_SHA512 = re.compile(r"^[0-9a-fA-F]{128}$")
_RE_URL = re.compile(r"^https?://", re.IGNORECASE)
_RE_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_RE_DOMAIN = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


# =============================================================================
# IOC CLASSIFICATION
# =============================================================================

def classify_ioc(value: str) -> str:
    """Return a short IOC type string for the given value."""
    v = value.strip()
    # Defang common obfuscation before classifying
    v_clean = (
        v.replace("hxxp://", "http://")
         .replace("hxxps://", "https://")
         .replace("[.]", ".")
         .replace("(.)", ".")
    )
    if _RE_IPV4.match(v_clean):
        return "ip"
    if _RE_IPV6.match(v_clean):
        return "ipv6"
    if _RE_URL.match(v_clean):
        return "url"
    if _RE_EMAIL.match(v_clean):
        return "email"
    if _RE_SHA512.match(v_clean):
        return "hash_sha512"
    if _RE_SHA256.match(v_clean):
        return "hash_sha256"
    if _RE_SHA1.match(v_clean):
        return "hash_sha1"
    if _RE_MD5.match(v_clean):
        return "hash_md5"
    if _RE_DOMAIN.match(v_clean):
        return "domain"
    return "unknown"


def ioc_type_group(ioc_type: str) -> str:
    """Map fine-grained type to one of: ip, domain, hash, url, email, other."""
    if ioc_type in ("ip", "ipv6"):
        return "ip"
    if ioc_type == "domain":
        return "domain"
    if ioc_type.startswith("hash_"):
        return "hash"
    if ioc_type == "url":
        return "url"
    if ioc_type == "email":
        return "email"
    return "other"


# =============================================================================
# FEEDLY API CLIENT
# =============================================================================

class FeedlyClient:
    """Minimal Feedly API client with retry logic."""

    def __init__(self, api_key: str, verbose: bool = False):
        self.verbose = verbose
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        })

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(f"  [DEBUG] {msg}", file=sys.stderr)

    def _request(
        self,
        method: str,
        endpoint: str,
        params: Optional[Dict] = None,
        retries: int = MAX_RETRIES,
    ) -> Any:
        """Make an authenticated API request with retry and rate-limit handling."""
        url = f"{BASE_URL}{endpoint}"
        self._log(f"{method} {url}  params={params}")

        for attempt in range(retries):
            try:
                response = self.session.request(
                    method, url, params=params, timeout=30
                )

                if response.status_code == 429:
                    wait = int(response.headers.get("Retry-After", RETRY_DELAY * (attempt + 1)))
                    print(f"  Rate limited — waiting {wait}s...", file=sys.stderr)
                    time.sleep(wait)
                    continue

                if response.status_code == 401:
                    raise SystemExit(
                        "Error: Authentication failed. Check your FEEDLY_API_KEY."
                    )

                if response.status_code == 404:
                    raise ValueError(
                        f"Resource not found: {url}\n"
                        "Verify the entity ID is correct and URL-encoded."
                    )

                if response.status_code >= 400:
                    if attempt < retries - 1:
                        time.sleep(RETRY_DELAY * (attempt + 1))
                        continue
                    raise ValueError(
                        f"API error {response.status_code}: {response.text[:300]}"
                    )

                time.sleep(RATE_LIMIT_DELAY)
                return response.json()

            except requests.exceptions.RequestException as e:
                if attempt < retries - 1:
                    time.sleep(RETRY_DELAY * (attempt + 1))
                    continue
                raise RuntimeError(f"Request failed after {retries} attempts: {e}") from e

        raise RuntimeError(f"All {retries} attempts exhausted for {url}")

    # ------------------------------------------------------------------
    # Step 1: Resolve threat actor name → entity ID
    # ------------------------------------------------------------------

    def search_threat_actors(self, query: str, count: int = 10) -> List[Dict]:
        """
        Search for threat actors by name using the autocomplete endpoint.
        Returns a list of matching entity dicts filtered to type=threatActor.
        """
        data = self._request(
            "GET",
            SEARCH_ENDPOINT,
            params={"query": query, "count": count},
        )

        # The API may return a list directly or wrap it in a key
        if isinstance(data, list):
            results = data
        elif isinstance(data, dict):
            results = (
                data.get("results")
                or data.get("entities")
                or data.get("suggestions")
                or []
            )
            if not results:
                # Flatten any top-level list values as a fallback
                for v in data.values():
                    if isinstance(v, list) and v:
                        results = v
                        break
        else:
            results = []

        self._log(f"Search returned {len(results)} raw results")

        actors = [r for r in results if r.get("type") == "threatActor"]
        self._log(f"Filtered to {len(actors)} threatActor entries")
        return actors

    # ------------------------------------------------------------------
    # Step 2: Fetch relationships (IOCs) for a resolved actor ID
    # ------------------------------------------------------------------

    def get_actor_relationships(
        self, actor_id: str, interval: str = "FOREVER"
    ) -> Dict:
        """
        Fetch relationship data for a threat actor.
        actor_id is URL-encoded in the path automatically.
        """
        encoded_id = quote(actor_id, safe="")
        endpoint = RELATIONSHIPS_ENDPOINT.format(actor_id=encoded_id)
        data = self._request(
            "GET",
            endpoint,
            params={"intervalType": interval},
        )
        self._log(f"Relationships response keys: {list(data.keys()) if isinstance(data, dict) else type(data)}")
        return data


# =============================================================================
# IOC EXTRACTION FROM RELATIONSHIPS RESPONSE
# =============================================================================

def extract_iocs(relationships: Any, verbose: bool = False) -> List[Dict]:
    """
    Parse the threat actor relationships response and return a list of IOC dicts.

    Each dict has:
      - value        : the raw IOC string (e.g. "192.168.1.1")
      - ioc_type     : fine-grained type (ip, domain, hash_sha256, url, …)
      - ioc_group    : coarse group (ip, domain, hash, url, email, other)
      - article_count: number of articles that mentioned this IOC
      - entity_id    : Feedly entity ID for the IOC

    The relationships endpoint groups data by relationship type.  IOC entities
    have type "indicatorOfCompromise".  This function inspects every section of
    the response so that newly-introduced fields are not silently dropped.
    """
    iocs: List[Dict] = []
    seen: set = set()

    def _process_entity_block(block: Any) -> None:
        """Extract a single IOC from a relationship block if it is an IOC entity."""
        if not isinstance(block, dict):
            return

        entity = block.get("entity") or block.get("indicatorOfCompromise") or {}
        if not isinstance(entity, dict):
            entity = {}

        entity_type = (
            entity.get("type")
            or block.get("type")
            or ""
        ).lower()

        if entity_type != "indicatorofcompromise":
            return

        label = (
            entity.get("label")
            or entity.get("value")
            or block.get("label")
            or block.get("value")
            or ""
        ).strip()

        if not label or label in seen:
            return
        seen.add(label)

        ioc_type = classify_ioc(label)
        iocs.append({
            "value": label,
            "ioc_type": ioc_type,
            "ioc_group": ioc_type_group(ioc_type),
            "article_count": block.get("articleCount") or block.get("article_count") or 0,
            "entity_id": entity.get("id") or block.get("id") or "",
        })

    def _walk(node: Any) -> None:
        """Recursively walk the response tree looking for IOC entity blocks."""
        if isinstance(node, list):
            for item in node:
                _walk(item)
        elif isinstance(node, dict):
            # Check if this dict itself is an IOC entity block
            _process_entity_block(node)
            # Also recurse into all values
            for v in node.values():
                if isinstance(v, (dict, list)):
                    _walk(v)

    if isinstance(relationships, dict):
        # Common top-level keys that may hold IOCs directly
        ioc_keys = [
            "ioc", "iocs", "indicatorOfCompromise", "indicators",
            "indicatorsOfCompromise", "indicator",
        ]
        for key in ioc_keys:
            if key in relationships:
                section = relationships[key]
                if isinstance(section, list):
                    for block in section:
                        _process_entity_block(block)
                elif isinstance(section, dict):
                    _process_entity_block(section)

        # Full recursive walk to catch IOCs nested in other sections
        _walk(relationships)

    if verbose and not iocs:
        print(
            "\n  [NOTE] No 'indicatorOfCompromise' entities found in the relationships "
            "response for this actor / time interval.\n"
            "  This can happen when:\n"
            "    • The actor has no IOCs linked in the selected time window — try "
            "--interval FOREVER\n"
            "    • Feedly has not yet extracted IOC relationships for this actor\n"
            "    • The actor entity ID is wrong — re-run the name search to verify\n",
            file=sys.stderr,
        )

    return iocs


# =============================================================================
# OUTPUT FORMATTERS
# =============================================================================

def format_text(iocs: List[Dict], actor_name: str, actor_id: str, interval: str) -> str:
    """Plain-text output: one IOC value per line, grouped by type."""
    lines = [
        f"# Feedly Threat Actor IOC Export",
        f"# Actor  : {actor_name}",
        f"# ID     : {actor_id}",
        f"# Window : {interval}",
        f"# Date   : {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"# Total  : {len(iocs)} IOC(s)",
        "",
    ]

    grouped: Dict[str, List[Dict]] = {}
    for ioc in iocs:
        grouped.setdefault(ioc["ioc_group"], []).append(ioc)

    for group, entries in sorted(grouped.items()):
        lines.append(f"## {group.upper()} ({len(entries)})")
        for e in sorted(entries, key=lambda x: x["value"]):
            lines.append(e["value"])
        lines.append("")

    return "\n".join(lines)


def format_json(iocs: List[Dict], actor_name: str, actor_id: str, interval: str) -> str:
    """JSON output with full metadata."""
    payload = {
        "meta": {
            "actor_name": actor_name,
            "actor_id": actor_id,
            "interval": interval,
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "total_iocs": len(iocs),
        },
        "iocs": iocs,
    }
    return json.dumps(payload, indent=2)


def format_csv(iocs: List[Dict], actor_name: str, actor_id: str, interval: str) -> str:
    """CSV output with one IOC per row."""
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=["value", "ioc_type", "ioc_group", "article_count", "entity_id",
                    "actor_name", "actor_id", "interval"],
        extrasaction="ignore",
    )
    writer.writeheader()
    for ioc in iocs:
        writer.writerow({
            **ioc,
            "actor_name": actor_name,
            "actor_id": actor_id,
            "interval": interval,
        })
    return buf.getvalue()


FORMATTERS = {
    "txt":  format_text,
    "json": format_json,
    "csv":  format_csv,
}


# =============================================================================
# CLI HELPERS
# =============================================================================

def pick_actor(actors: List[Dict], query: str) -> Optional[Dict]:
    """
    If exactly one match return it.  If multiple, print a numbered menu and
    ask the user to choose.  Returns None if the user cancels.
    """
    if not actors:
        print(f"No threat actors found matching '{query}'.", file=sys.stderr)
        return None

    if len(actors) == 1:
        return actors[0]

    print(f"\nMultiple threat actors matched '{query}':\n")
    for i, a in enumerate(actors, 1):
        aliases = a.get("aliases", [])
        alias_str = f"  ({', '.join(aliases[:3])}{'…' if len(aliases) > 3 else ''})" if aliases else ""
        print(f"  [{i}] {a.get('label', 'Unknown')}{alias_str}")
        print(f"       ID: {a.get('id', '')}")
    print(f"  [0] Cancel\n")

    while True:
        try:
            choice = input("Select actor [1]: ").strip() or "1"
            idx = int(choice)
        except (ValueError, EOFError):
            idx = -1

        if idx == 0:
            return None
        if 1 <= idx <= len(actors):
            return actors[idx - 1]
        print(f"  Enter a number between 0 and {len(actors)}.")


def parse_type_filter(raw: str) -> Optional[set]:
    """Parse comma-separated IOC group filter, e.g. 'ip,domain,hash'."""
    if not raw or raw.lower() == "all":
        return None
    valid = {"ip", "domain", "hash", "url", "email", "other"}
    requested = {t.strip().lower() for t in raw.split(",")}
    unknown = requested - valid
    if unknown:
        raise argparse.ArgumentTypeError(
            f"Unknown IOC type(s): {', '.join(sorted(unknown))}. "
            f"Valid choices: {', '.join(sorted(valid))}"
        )
    return requested


# =============================================================================
# MAIN
# =============================================================================

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="feedly_threat_actor_ioc.py",
        description=(
            "Extract IOCs (IPs, domains, hashes) associated with a Feedly "
            "threat actor entity.\n\n"
            "Two-step workflow:\n"
            "  1. Resolve actor name → Feedly entity ID (search step)\n"
            "  2. Fetch IOCs from the threat actor relationships endpoint\n\n"
            "Set FEEDLY_API_KEY in your environment or a .env file."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--actor", "-a",
        metavar="NAME",
        help='Threat actor name to search for (e.g. "Lazarus Group", "APT28")',
    )
    source.add_argument(
        "--actor-id", "-i",
        metavar="ENTITY_ID",
        help=(
            "Skip the search step and use this entity ID directly "
            '(e.g. "nlp/f/entity/gz:ta:68391641-…")'
        ),
    )

    p.add_argument(
        "--interval",
        choices=VALID_INTERVALS,
        default="FOREVER",
        metavar="WINDOW",
        help=(
            f"Time window for relationships. "
            f"Choices: {', '.join(VALID_INTERVALS)}. Default: FOREVER"
        ),
    )
    p.add_argument(
        "--type", "-t",
        dest="ioc_filter",
        default="all",
        metavar="TYPES",
        help=(
            "Comma-separated IOC type filter: ip, domain, hash, url, email, other, all. "
            "Default: all"
        ),
    )
    p.add_argument(
        "--format", "-f",
        choices=list(FORMATTERS),
        default="txt",
        help="Output format: txt, json, csv. Default: txt",
    )
    p.add_argument(
        "--output", "-o",
        metavar="FILE",
        help="Write output to FILE instead of stdout",
    )
    p.add_argument(
        "--search-count",
        type=int,
        default=10,
        metavar="N",
        help="Max number of actor candidates to return in the search step (default: 10)",
    )
    p.add_argument(
        "--config", "-c",
        metavar="FILE",
        help="Path to YAML config file (default: config.yaml in current/script directory)",
    )
    p.add_argument(
        "--api-key",
        metavar="KEY",
        help="Override the API key from environment / .env file",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Resolve the actor name and print its entity ID, but skip the IOC fetch",
    )
    p.add_argument(
        "--dump-raw",
        action="store_true",
        help="Print the raw relationships API response to stderr (for debugging)",
    )
    p.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Print debug information to stderr",
    )
    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    # ------------------------------------------------------------------ config
    cfg = load_config(args.config)
    feedly_cfg = cfg.get("feedly", {}) if cfg else {}
    defaults_cfg = cfg.get("defaults", {}) if cfg else {}

    # CLI args take priority over config file
    api_key = (
        args.api_key
        or feedly_cfg.get("api_token")
        or API_KEY
    )
    if api_key == "APIKEYHERE":
        parser.error(
            "No API key found. Set FEEDLY_API_KEY in your environment, a .env file, "
            "or feedly.api_token in config.yaml. Or pass --api-key KEY."
        )

    # Apply config-file defaults for options the user did not set on the CLI
    if args.interval == "FOREVER" and defaults_cfg.get("interval"):
        args.interval = defaults_cfg["interval"]
    if args.format == "txt" and defaults_cfg.get("format"):
        args.format = defaults_cfg["format"]
    if args.ioc_filter == "all" and defaults_cfg.get("ioc_types"):
        args.ioc_filter = defaults_cfg["ioc_types"]
    if not args.output and defaults_cfg.get("output_dir"):
        # Build a timestamped filename inside the configured output directory
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        os.makedirs(defaults_cfg["output_dir"], exist_ok=True)
        args.output = os.path.join(
            defaults_cfg["output_dir"],
            f"iocs_{ts}.{args.format}",
        )

    try:
        ioc_filter = parse_type_filter(args.ioc_filter)
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))

    client = FeedlyClient(api_key=api_key, verbose=args.verbose)

    # ------------------------------------------------ Step 1: resolve actor ID
    if args.actor_id:
        actor_id = args.actor_id
        actor_name = actor_id  # placeholder; will be overwritten if search succeeds
        print(f"Using actor ID directly: {actor_id}", file=sys.stderr)
    else:
        print(f"Searching for threat actor: '{args.actor}' …", file=sys.stderr)
        try:
            candidates = client.search_threat_actors(args.actor, count=args.search_count)
        except (ValueError, RuntimeError) as exc:
            print(f"Error during search: {exc}", file=sys.stderr)
            sys.exit(1)

        chosen = pick_actor(candidates, args.actor)
        if chosen is None:
            print("No actor selected — exiting.", file=sys.stderr)
            sys.exit(0)

        actor_id = chosen["id"]
        actor_name = chosen.get("label", actor_id)
        print(f"Resolved: {actor_name}", file=sys.stderr)
        print(f"Entity ID: {actor_id}", file=sys.stderr)

    if args.dry_run:
        print(f"\n[Dry run] Actor: {actor_name}  |  ID: {actor_id}", file=sys.stderr)
        print("[Dry run] Skipping IOC fetch.", file=sys.stderr)
        sys.exit(0)

    # --------------------------------------- Step 2: fetch actor relationships
    print(
        f"Fetching relationships (interval={args.interval}) …",
        file=sys.stderr,
    )
    try:
        raw = client.get_actor_relationships(actor_id, interval=args.interval)
    except (ValueError, RuntimeError) as exc:
        print(f"Error fetching relationships: {exc}", file=sys.stderr)
        sys.exit(1)

    if args.dump_raw:
        print("\n--- RAW RESPONSE ---", file=sys.stderr)
        print(json.dumps(raw, indent=2), file=sys.stderr)
        print("--- END RAW RESPONSE ---\n", file=sys.stderr)

    # -------------------------------------------------- extract & filter IOCs
    iocs = extract_iocs(raw, verbose=args.verbose)

    if ioc_filter:
        iocs = [i for i in iocs if i["ioc_group"] in ioc_filter]

    # --------------------------------------------------------- print summary
    total = len(iocs)
    if total == 0:
        print("No IOCs found matching the given criteria.", file=sys.stderr)
    else:
        counts: Dict[str, int] = {}
        for ioc in iocs:
            counts[ioc["ioc_group"]] = counts.get(ioc["ioc_group"], 0) + 1
        summary = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items()))
        print(f"Found {total} IOC(s)  [{summary}]", file=sys.stderr)

    # --------------------------------------------------------- format output
    formatter = FORMATTERS[args.format]
    output_text = formatter(iocs, actor_name, actor_id, args.interval)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(output_text)
            print(f"Output written to: {args.output}", file=sys.stderr)
        except OSError as exc:
            print(f"Error writing to {args.output}: {exc}", file=sys.stderr)
            sys.exit(1)
    else:
        print(output_text)


if __name__ == "__main__":
    main()
