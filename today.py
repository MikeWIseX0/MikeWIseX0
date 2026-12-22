import argparse
import calendar
import concurrent.futures
import datetime
import gzip
import hashlib
import http.client
import json
import os
import ssl
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / 'profile.json'
ASCII_PATH = BASE_DIR / 'ascii_art.txt'
SCRIPT_PATH = Path(__file__).resolve()
README_PATH = BASE_DIR / 'README.md'
SNAPSHOT_PATH = BASE_DIR / 'cache' / 'stats_snapshot.json'
MIN_LINE_WIDTH = 54
CACHE_COMMENT_LINES = 4
MAX_LOC_WORKERS = 4
QUERY_COUNT = {
    'fingerprint_query': 0,
    'user_repos_query': 0,
    'commit_history_query': 0,
}
_QUERY_LOCK = threading.Lock()
_THREAD_LOCAL = threading.local()
_SSL_CONTEXT = ssl.create_default_context()
HEADERS = {}
USER_NAME = 'MikeWIseX0'
OWNER_ID = None

# Geometry of the crisp box-drawing retro terminal window overlaid at cols 60..111, rows 1..18
ASCII_WIN_COL = 60
ASCII_WIN_WIDTH = 52
ASCII_WIN_TOP_ROW = 1
ASCII_WIN_BOTTOM_ROW = 18


def format_plural(unit):
    return 's' if unit != 1 else ''


def _add_months(d, months):
    """Add whole calendar months to date d, clamping day to the target month's length."""
    total_m = (d.year * 12 + (d.month - 1)) + months
    year, month_idx = divmod(total_m, 12)
    month = month_idx + 1
    day = min(d.day, calendar.monthrange(year, month)[1])
    return datetime.date(year, month, day)


def elapsed_ymd(start_date, today=None):
    """Return exact 'X years, Y months, Z days' elapsed since start_date (handles month-end & leap years)."""
    if today is None:
        today = datetime.datetime.now(datetime.timezone.utc).date()
    if today < start_date:
        return '0 years, 0 months, 0 days'
    total_months = (today.year - start_date.year) * 12 + (today.month - start_date.month)
    anchor = _add_months(start_date, total_months)
    if anchor > today:
        total_months -= 1
        anchor = _add_months(start_date, total_months)
    years, months = divmod(total_months, 12)
    days = (today - anchor).days
    return '{} {}, {} {}, {} {}'.format(
        years, 'year' + format_plural(years),
        months, 'month' + format_plural(months),
        days, 'day' + format_plural(days),
    )


def query_count(func_id):
    with _QUERY_LOCK:
        QUERY_COUNT[func_id] += 1


def _get_https_conn():
    """Return a thread-local persistent HTTPSConnection for HTTP/1.1 Keep-Alive reuse."""
    conn = getattr(_THREAD_LOCAL, 'conn', None)
    if conn is None:
        conn = http.client.HTTPSConnection('api.github.com', timeout=30, context=_SSL_CONTEXT)
        _THREAD_LOCAL.conn = conn
    return conn


def _reset_https_conn():
    conn = getattr(_THREAD_LOCAL, 'conn', None)
    if conn is not None:
        try:
            conn.close()
        except OSError:
            pass
        _THREAD_LOCAL.conn = None


def graphql_post(func_name, query, variables, raise_on_error=True, retries=2):
    """Send a GitHub GraphQL request over a persistent gzip-enabled Keep-Alive TLS socket."""
    body = json.dumps({'query': query, 'variables': variables}).encode('utf-8')
    req_headers = {
        **HEADERS,
        'Content-Type': 'application/json',
        'Accept-Encoding': 'gzip',
        'Connection': 'keep-alive',
        'User-Agent': f'{USER_NAME}-profile-builder',
    }
    status = 0
    raw = ''
    for attempt in range(retries + 1):
        try:
            conn = _get_https_conn()
            conn.request('POST', '/graphql', body=body, headers=req_headers)
            resp = conn.getresponse()
            status = resp.status
            raw_bytes = resp.read()
            if (resp.getheader('Content-Encoding') or '').lower() == 'gzip':
                raw_bytes = gzip.decompress(raw_bytes)
            raw = raw_bytes.decode('utf-8', errors='replace')
            if status == 200:
                break
            if status in (502, 503, 504) and attempt < retries:
                _reset_https_conn()
                time.sleep(1.5 * (attempt + 1))
                continue
            if not raise_on_error:
                return status, raw
            raise RuntimeError(f"{func_name} failed with HTTP {status}")
        except (http.client.HTTPException, OSError) as err:
            _reset_https_conn()
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            if not raise_on_error:
                return 0, str(err)
            raise RuntimeError(f"{func_name} network error: {err}") from err

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as err:
        if not raise_on_error:
            return status, raw
        raise RuntimeError(f"{func_name} returned invalid JSON") from err

    if 'errors' in payload:
        if not raise_on_error:
            return status, payload
        raise RuntimeError(f"{func_name} GraphQL errors: {payload['errors']}")
    return status, payload


def simple_request(func_name, query, variables):
    _, payload = graphql_post(func_name, query, variables, raise_on_error=True)
    return payload


def _read_lf_bytes(path):
    """Read file bytes with normalized LF line endings so hashes match across OSes."""
    return path.read_bytes().replace(b'\r\n', b'\n')


def compute_config_hash():
    """Hash profile.json, ascii_art.txt, and today.py to detect any local/template edit."""
    h = hashlib.sha256()
    for p in (CONFIG_PATH, ASCII_PATH, SCRIPT_PATH):
        h.update(_read_lf_bytes(p))
        h.update(b'\0')
    return h.hexdigest()


def fingerprint_from_nodes(nodes):
    """Compute a deterministic privacy-safe SHA-256 fingerprint from repository metadata nodes."""
    rows = []
    for n in nodes:
        if not n or not n.get('nameWithOwner'):
            continue
        target = (n.get('defaultBranchRef') or {}).get('target') or {}
        head_oid = target.get('oid') or ''
        commit_total = (target.get('history') or {}).get('totalCount', 0)
        rows.append((
            n['nameWithOwner'],
            bool(n.get('isPrivate')),
            bool(n.get('isFork')),
            int(n.get('stargazerCount', 0)),
            head_oid,
            int(commit_total),
            n.get('pushedAt') or '',
            n.get('updatedAt') or '',
            n.get('description') or '',
        ))
    rows.sort()
    return hashlib.sha256(json.dumps(rows, separators=(',', ':')).encode('utf-8')).hexdigest()


def fetch_remote_fingerprint():
    """1-call lightweight check across all accessible repos to detect any remote change."""
    nodes_by_name = {}
    cursor = None
    query = '''
    query ($login: String!, $cursor: String) {
        user(login: $login) {
            repositories(
                first: 100
                after: $cursor
                ownerAffiliations: [OWNER, COLLABORATOR, ORGANIZATION_MEMBER]
            ) {
                edges {
                    node {
                        nameWithOwner
                        isPrivate
                        isFork
                        stargazerCount
                        pushedAt
                        updatedAt
                        description
                        defaultBranchRef {
                            target {
                                ... on Commit {
                                    oid
                                    history {
                                        totalCount
                                    }
                                }
                            }
                        }
                    }
                }
                pageInfo {
                    endCursor
                    hasNextPage
                }
            }
        }
    }'''
    while True:
        query_count('fingerprint_query')
        payload = simple_request('fingerprint_query', query, {'login': USER_NAME, 'cursor': cursor})
        repos = (payload.get('data') or {}).get('user', {}).get('repositories') or {}
        for edge in repos.get('edges') or []:
            n = (edge or {}).get('node')
            if n and n.get('nameWithOwner'):
                nodes_by_name[n['nameWithOwner'].lower()] = n
        if not (repos.get('pageInfo') or {}).get('hasNextPage'):
            break
        cursor = repos['pageInfo']['endCursor']

    return fingerprint_from_nodes(nodes_by_name.values())


def fetch_user_and_repos():
    """Fetch user ID, creation timestamp, and all accessible repositories in a single paginated query."""
    nodes_by_name = {}
    cursor = None
    owner_id = None
    created_at = None
    query = '''
    query ($login: String!, $cursor: String) {
        user(login: $login) {
            id
            createdAt
            repositories(
                first: 60
                after: $cursor
                ownerAffiliations: [OWNER, COLLABORATOR, ORGANIZATION_MEMBER]
            ) {
                edges {
                    node {
                        ... on Repository {
                            name
                            nameWithOwner
                            owner {
                                login
                            }
                            url
                            description
                            isFork
                            isPrivate
                            pushedAt
                            updatedAt
                            stargazerCount
                            primaryLanguage {
                                name
                            }
                            languages(first: 10, orderBy: {field: SIZE, direction: DESC}) {
                                edges {
                                    size
                                    node {
                                        name
                                        color
                                    }
                                }
                            }
                            defaultBranchRef {
                                target {
                                    ... on Commit {
                                        oid
                                        history {
                                            totalCount
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                pageInfo {
                    endCursor
                    hasNextPage
                }
            }
        }
    }'''
    while True:
        query_count('user_repos_query')
        payload = simple_request('user_repos_query', query, {'login': USER_NAME, 'cursor': cursor})
        user = (payload.get('data') or {}).get('user') or {}
        if owner_id is None:
            owner_id = {'id': user['id']}
            created_at = user['createdAt']
        repos = user.get('repositories') or {}
        for edge in repos.get('edges') or []:
            node = (edge or {}).get('node')
            if node and node.get('nameWithOwner'):
                nodes_by_name[node['nameWithOwner'].lower()] = node
        if not (repos.get('pageInfo') or {}).get('hasNextPage'):
            break
        cursor = repos['pageInfo']['endCursor']

    return owner_id, created_at, list(nodes_by_name.values())


def fetch_repo_loc(owner, repo_name):
    """Iteratively paginate a repository's commit history and sum commits and LOC by OWNER_ID."""
    addition_total = 0
    deletion_total = 0
    my_commits = 0
    cursor = None
    query = '''
    query ($repo_name: String!, $owner: String!, $cursor: String) {
        repository(name: $repo_name, owner: $owner) {
            defaultBranchRef {
                target {
                    ... on Commit {
                        history(first: 100, after: $cursor) {
                            edges {
                                node {
                                    author {
                                        user {
                                            id
                                        }
                                    }
                                    deletions
                                    additions
                                }
                            }
                            pageInfo {
                                endCursor
                                hasNextPage
                            }
                        }
                    }
                }
            }
        }
    }'''
    while True:
        query_count('commit_history_query')
        status, payload = graphql_post(
            'commit_history_query',
            query,
            {'repo_name': repo_name, 'owner': owner, 'cursor': cursor},
            raise_on_error=False,
        )
        if status != 200 or not isinstance(payload, dict) or 'errors' in payload:
            if status == 403:
                raise RuntimeError('GitHub secondary rate limit hit while fetching commit history.')
            raise RuntimeError(f"commit_history_query failed with HTTP {status}")

        repo_obj = (payload.get('data') or {}).get('repository')
        if repo_obj is None:
            return 0, 0, 0
        history = ((repo_obj.get('defaultBranchRef') or {}).get('target') or {}).get('history')
        if not history:
            return 0, 0, 0
        edges = history.get('edges') or []
        for edge in edges:
            node = (edge or {}).get('node')
            if not node:
                continue
            author = node.get('author')
            if author and author.get('user') == OWNER_ID:
                my_commits += 1
                addition_total += int(node.get('additions', 0))
                deletion_total += int(node.get('deletions', 0))

        if not edges or not (history.get('pageInfo') or {}).get('hasNextPage'):
            return addition_total, deletion_total, my_commits
        cursor = history['pageInfo']['endCursor']


def cache_path():
    cache_dir = BASE_DIR / 'cache'
    os.makedirs(cache_dir, exist_ok=True)
    return cache_dir / (hashlib.sha256(USER_NAME.encode('utf-8')).hexdigest() + '.txt')


def read_cache_file(comment_size=CACHE_COMMENT_LINES):
    """Load hashed per-repository commit/LOC cache as a dict keyed by repo_hash."""
    filename = cache_path()
    default_comment = [
        '# Per-repository commit and LOC cache (repository names are SHA-256 hashed)\n',
        '# Format: <sha256_repo_hash> <head_oid> <authored_commits> <additions> <deletions>\n',
        '# Automatically maintained by today.py\n',
        '\n',
    ][:comment_size]
    if not filename.exists():
        return default_comment, {}

    raw_lines = filename.read_text(encoding='utf-8').splitlines(keepends=True)
    comment = raw_lines[:comment_size] if len(raw_lines) >= comment_size else default_comment
    entries = {}
    for line in raw_lines[comment_size:]:
        parts = line.split()
        if len(parts) == 5:
            try:
                entries[parts[0]] = (parts[1], int(parts[2]), int(parts[3]), int(parts[4]))
            except ValueError:
                continue
    return comment, entries


def write_cache_file(entries, comment):
    """Persist hashed cache deterministically sorted by repo_hash (LF endings)."""
    lines = list(comment)
    for repo_hash in sorted(entries):
        head_oid, my_c, adds, dels = entries[repo_hash]
        lines.append(f"{repo_hash} {head_oid} {my_c} {adds} {dels}\n")
    cache_path().write_text(''.join(lines), encoding='utf-8', newline='\n')


def _fetch_repo_loc_worker(owner, repo_name):
    """Worker wrapper that ensures thread-local keep-alive sockets are closed before thread exit."""
    try:
        return fetch_repo_loc(owner, repo_name)
    finally:
        _reset_https_conn()


def cache_builder(nodes, comment_size=CACHE_COMMENT_LINES, force_cache=False):
    """Incrementally update commit/LOC cache keyed by repo_hash + HEAD oid, fetching dirty repos concurrently."""
    cache_comment, prev_entries = read_cache_file(comment_size)
    if force_cache:
        prev_entries = {}

    active_entries = {}
    dirty_jobs = []
    for node in nodes:
        repo_name_with_owner = node['nameWithOwner']
        repo_hash = hashlib.sha256(repo_name_with_owner.encode('utf-8')).hexdigest()
        target = (node.get('defaultBranchRef') or {}).get('target') or {}
        head_oid = target.get('oid')
        if not head_oid:
            active_entries[repo_hash] = ('none', 0, 0, 0)
            continue

        cached = prev_entries.get(repo_hash)
        if cached is not None and cached[0] == head_oid:
            active_entries[repo_hash] = cached
        else:
            owner, repo_name = repo_name_with_owner.split('/', 1)
            dirty_jobs.append((repo_hash, head_oid, owner, repo_name))

    try:
        if len(dirty_jobs) == 1:
            repo_hash, head_oid, owner, repo_name = dirty_jobs[0]
            adds, dels, my_commits = fetch_repo_loc(owner, repo_name)
            active_entries[repo_hash] = (head_oid, my_commits, adds, dels)
        elif len(dirty_jobs) > 1:
            workers = min(MAX_LOC_WORKERS, len(dirty_jobs))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                future_map = {
                    pool.submit(_fetch_repo_loc_worker, owner, repo_name): (repo_hash, head_oid)
                    for repo_hash, head_oid, owner, repo_name in dirty_jobs
                }
                for fut in concurrent.futures.as_completed(future_map):
                    repo_hash, head_oid = future_map[fut]
                    adds, dels, my_commits = fut.result()
                    active_entries[repo_hash] = (head_oid, my_commits, adds, dels)
    except Exception:
        write_cache_file({**prev_entries, **active_entries}, cache_comment)
        raise

    write_cache_file(active_entries, cache_comment)

    commits = sum(v[1] for v in active_entries.values())
    contributed_with_commits = sum(1 for v in active_entries.values() if v[1] > 0)
    loc_add = sum(v[2] for v in active_entries.values())
    loc_del = sum(v[3] for v in active_entries.values())
    return commits, loc_add, loc_del, loc_add - loc_del, contributed_with_commits


def aggregate_languages(nodes, max_languages=4):
    """Aggregate language byte totals across repos without storing repo names."""
    totals = {}
    colors = {}
    for node in nodes:
        for edge in node.get('languages', {}).get('edges', []):
            lang = edge['node']['name']
            size = edge['size']
            totals[lang] = totals.get(lang, 0) + size
            if edge['node'].get('color'):
                colors[lang] = edge['node']['color']
    grand_total = sum(totals.values())
    if grand_total <= 0:
        return []
    ranked = sorted(totals.items(), key=lambda kv: kv[1], reverse=True)[:max_languages]
    top_sum = sum(size for _, size in ranked)
    return [
        {
            'name': name,
            'percent': round(size / top_sum * 100.0, 1),
            'color': colors.get(name, '#8b949e'),
        }
        for name, size in ranked
    ]


def shorten_summary(text, max_len=24):
    """Trim a repository description cleanly on a word boundary."""
    clean = ' '.join((text or '').split())
    if not clean:
        return ''
    if len(clean) <= max_len:
        return clean
    cut = clean[:max_len - 1].rsplit(' ', 1)[0].rstrip('.,;:-')
    return (cut or clean[:max_len - 1]) + '…'


def build_public_repos(config, owner_nodes):
    """Automatically collect public repos sorted by most recently updated."""
    watcher_cfg = config.get('repo_watcher', {})
    exclude_forks = bool(watcher_cfg.get('exclude_forks', True))
    profile_repo_lower = USER_NAME.lower()
    ignored = {name.lower() for name in watcher_cfg.get('ignore_repos', [])}

    candidates = [
        n for n in owner_nodes
        if not n['isPrivate']
        and not (exclude_forks and n['isFork'])
        and n['name'].lower() not in ignored
        and n['name'].lower() != profile_repo_lower
    ]
    candidates.sort(key=lambda n: n.get('pushedAt') or n.get('updatedAt') or '', reverse=True)

    entries = []
    for node in candidates:
        lang = (node.get('primaryLanguage') or {}).get('name')
        desc = shorten_summary(node.get('description') or '', max_len=24)
        summary = desc or (f"{lang} project" if lang else '')
        entries.append({
            'display_name': node['name'],
            'summary': summary,
            'url': node['url'],
            'stars': int(node.get('stargazerCount', 0)),
            'pushed_at': node.get('pushedAt') or node.get('updatedAt') or '',
        })
    return entries


def default_snapshot():
    return {
        'repos': 0,
        'contrib': 0,
        'stars': 0,
        'commits': 0,
        'loc_add': 0,
        'loc_del': 0,
        'loc_total': 0,
        'languages': [],
        'public_repos': [],
        'synced_at': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d'),
    }


def load_snapshot(config):
    defaults = default_snapshot()
    if not SNAPSHOT_PATH.exists():
        return defaults
    try:
        saved = json.loads(SNAPSHOT_PATH.read_text(encoding='utf-8'))
        if not isinstance(saved, dict):
            return defaults
        merged = {**defaults, **saved}
        ignored = {name.lower() for name in config.get('repo_watcher', {}).get('ignore_repos', [])}
        raw_repos = saved.get('public_repos')
        if raw_repos is None:
            raw_repos = [
                {
                    'display_name': w['display_name'],
                    'summary': shorten_summary(w.get('summary', ''), max_len=24),
                    'url': w.get('url'),
                    'stars': int(w.get('stars', 0)),
                    'pushed_at': w.get('pushed_at', ''),
                }
                for w in saved.get('watched_repos', [])
                if w.get('is_public') and w.get('url')
            ]
        merged['public_repos'] = [
            r for r in raw_repos
            if r.get('display_name', '').lower() not in ignored
        ]
        return merged
    except (OSError, json.JSONDecodeError, ValueError) as err:
        print(f"Warning: could not read {SNAPSHOT_PATH}: {err}", file=sys.stderr)
        return defaults


def save_snapshot(snapshot):
    os.makedirs(SNAPSHOT_PATH.parent, exist_ok=True)
    SNAPSHOT_PATH.write_text(json.dumps(snapshot, indent=2) + '\n', encoding='utf-8', newline='\n')


def make_dots(avail):
    if avail <= 0:
        return ''
    if avail == 1:
        return ' '
    if avail == 2:
        return '. '
    return ' ' + ('.' * (avail - 2)) + ' '


def fmt_int(value):
    return f"{value:,}" if isinstance(value, int) else str(value)


def format_latest_repo(public_repos):
    """Format the most recently updated public repo for AUTO_LATEST_REPO rows."""
    if not public_repos:
        return 'None yet'
    latest = public_repos[0]
    summary = latest.get('summary', '')
    return f"{latest['display_name']} ({summary})" if summary else latest['display_name']


def resolve_rows(rows, age_str, latest_repo_str=''):
    resolved = []
    for row in rows:
        if row.get('spacer'):
            resolved.append((None, None))
            continue
        key = str(row['key'])
        raw_val = str(row['value']).strip()
        if raw_val.upper() == 'AUTO':
            val = age_str
        elif raw_val.upper() == 'AUTO_LATEST_REPO':
            val = latest_repo_str
        else:
            val = str(row['value'])
        resolved.append((key, val))
    return resolved


def format_lang_pct(percent):
    val = float(percent)
    if 0 < val < 0.5:
        return '<1%'
    return f"{val:.0f}%"


def compute_line_width(left_title, left_rows, right_title, right_rows, stats_title, stats, languages=None):
    needed = MIN_LINE_WIDTH
    for title in (left_title, right_title, stats_title):
        needed = max(needed, len(title) + 8)
    for key, val in left_rows + right_rows:
        if key is None:
            continue
        needed = max(needed, 2 + len(key) + 1 + 4 + len(val))
    repo_str = fmt_int(stats['repos'])
    contrib_str = fmt_int(stats['contrib'])
    star_str = fmt_int(stats['stars'])
    commit_str = fmt_int(stats['commits'])
    loc_str = fmt_int(stats['loc_total'])
    add_str = fmt_int(stats['loc_add'])
    del_str = fmt_int(stats['loc_del'])

    needed = max(needed, 33 + max(3, 6 - len(repo_str)) + len(repo_str) + len(contrib_str) + 4 + len(star_str))
    needed = max(needed, len('. Commits:') + 4 + len(commit_str))
    needed = max(needed, 27 + 4 + len(loc_str) + len(add_str) + len(del_str))

    if languages:
        item_widths = [14.0 + len(f"{lang['name']} {format_lang_pct(lang['percent'])}") * 7.6 for lang in languages]
        legend_px = sum(item_widths) + 12.0 * max(0, len(languages) - 1)
        needed = max(needed, int((legend_px + 8.99) // 9.0))
    return needed


def build_ascii_window_lines(total_rows, title='PROJECT.EXE'):
    """Build a crisp, unbroken 4-sided box-drawing retro terminal overlay."""
    inner_w = ASCII_WIN_WIDTH - 2
    controls = '[-] [□] [x]'
    clean_title = str(title).strip()[:inner_w - len(controls) - 3]
    pad = max(1, inner_w - 1 - len(clean_title) - len(controls) - 1)
    prefix = ' ' * ASCII_WIN_COL

    rows = [''] * total_rows
    if total_rows > ASCII_WIN_BOTTOM_ROW:
        rows[ASCII_WIN_TOP_ROW] = prefix + '┌' + ('─' * inner_w) + '┐'
        rows[ASCII_WIN_TOP_ROW + 1] = prefix + '│ ' + clean_title + (' ' * pad) + controls + ' │'
        rows[ASCII_WIN_TOP_ROW + 2] = prefix + '├' + ('─' * inner_w) + '┤'
        for r in range(ASCII_WIN_TOP_ROW + 3, ASCII_WIN_BOTTOM_ROW):
            rows[r] = prefix + '│' + (' ' * inner_w) + '│'
        rows[ASCII_WIN_BOTTOM_ROW] = prefix + '└' + ('─' * inner_w) + '┘'
    return rows


def render_svg(config, ascii_lines, mode, age_str, snapshot):
    theme = config['themes'][mode]
    stats_cfg = config['stats_section']
    left_title = str(config['left_section']['title'])
    right_title = str(config['right_section']['title'])
    stats_title = str(stats_cfg['title'])
    window_title = str(config.get('window_title', f"{USER_NAME.lower()}@github: ~/profile"))
    accent_enabled = bool(config.get('ascii_window_accent', True))
    ascii_window_title = str(config.get('ascii_window_title', 'PROJECT.EXE'))
    animations_enabled = bool(config.get('animations', True))

    latest_repo_str = format_latest_repo(snapshot.get('public_repos', []))
    left_rows = resolve_rows(config['left_section']['rows'], age_str, latest_repo_str)
    right_rows = resolve_rows(config['right_section']['rows'], age_str, latest_repo_str)

    languages = snapshot.get('languages', []) if stats_cfg.get('show_languages', True) else []
    line_width = compute_line_width(left_title, left_rows, right_title, right_rows, stats_title, snapshot, languages)

    col_px = int(round(line_width * 9.0))
    margin_x = 34
    gutter_x = 56
    ascii_cols = max((len(line) for line in ascii_lines), default=0)
    min_ascii_width = int(round(ascii_cols * 5.95)) + 40
    svg_width = max(1100, margin_x * 2 + col_px * 2 + gutter_x, min_ascii_width)
    lx = margin_x
    rx = svg_width - margin_x - col_px

    titlebar_h = 34
    ascii_top = titlebar_h + 22
    ascii_lh = 11
    ascii_x = max(20, int(round((svg_width - ascii_cols * 5.95) / 2)))
    divider_y = ascii_top + len(ascii_lines) * ascii_lh + 4
    body_top_y = divider_y + 26
    row_lh = 22

    lang_block_h = 46 if languages else 0

    left_end_y = body_top_y + len(left_rows) * row_lh
    stats_y = body_top_y + (len(right_rows) + 2) * row_lh
    right_end_y = stats_y + 3 * row_lh + lang_block_h

    content_bottom_y = max(left_end_y, right_end_y)
    show_footer = stats_cfg.get('show_synced_footer', False) or stats_cfg.get('show_color_palette', False)
    footer_div_y = content_bottom_y + 18
    svg_height = (footer_div_y + 38) if show_footer else (content_bottom_y + 24)

    def row_attrs(delay_ms):
        if not animations_enabled:
            return ''
        return f' class="row" style="animation-delay: {delay_ms}ms;"'

    def header_line(x, y, title, delay_ms=0):
        dash_count = max(1, line_width - len(title) - 5)
        return (
            f'<text x="{x}" y="{y}" fill="{theme["fg"]}"{row_attrs(delay_ms)}>'
            f'{escape(title)} -' + ('—' * dash_count) + '-—-</text>'
        )

    def kv_line(x, y, key, val_str, delay_ms=0, bold_val=False):
        key_xml = '.'.join(f'<tspan class="key">{escape(part)}</tspan>' for part in key.split('.'))
        prefix_len = 2 + len(key) + 1
        dots = make_dots(line_width - prefix_len - len(val_str))
        val_cls = 'value stat' if bold_val else 'value'
        return (
            f'<text x="{x}" y="{y}" fill="{theme["fg"]}"{row_attrs(delay_ms)}>'
            f'<tspan class="cc">. </tspan>{key_xml}:'
            f'<tspan class="cc">{dots}</tspan>'
            f'<tspan class="{val_cls}">{escape(val_str)}</tspan>'
            f'</text>'
        )

    ascii_base_tspans = '\n'.join(
        f'<tspan x="{ascii_x}" y="{ascii_top + i * ascii_lh}">{escape(line)}</tspan>'
        for i, line in enumerate(ascii_lines)
    )
    accent_ascii_lines = build_ascii_window_lines(len(ascii_lines), ascii_window_title) if accent_enabled else []
    ascii_accent_tspans = '\n'.join(
        f'<tspan x="{ascii_x}" y="{ascii_top + i * ascii_lh}">{escape(line)}</tspan>'
        for i, line in enumerate(accent_ascii_lines)
        if line
    )

    left_xml = [header_line(lx, body_top_y, left_title, delay_ms=40)]
    left_delay_step = 0
    for idx, (key, val) in enumerate(left_rows, start=1):
        if key is None:
            continue
        left_delay_step += 1
        y = body_top_y + idx * row_lh
        left_xml.append(kv_line(lx, y, key, val, delay_ms=40 + left_delay_step * 25))

    right_xml = [header_line(rx, body_top_y, right_title, delay_ms=60)]
    right_delay_step = 0
    for idx, (key, val) in enumerate(right_rows, start=1):
        if key is None:
            continue
        right_delay_step += 1
        y = body_top_y + idx * row_lh
        right_xml.append(kv_line(rx, y, key, val, delay_ms=60 + right_delay_step * 25))

    repo_str = fmt_int(snapshot['repos'])
    contrib_str = fmt_int(snapshot['contrib'])
    star_str = fmt_int(snapshot['stars'])
    commit_str = fmt_int(snapshot['commits'])
    loc_str = fmt_int(snapshot['loc_total'])
    add_str = fmt_int(snapshot['loc_add'])
    del_str = fmt_int(snapshot['loc_del'])

    repo_dots = make_dots(max(3, 6 - len(repo_str)))
    star_dots = make_dots(line_width - (33 + len(repo_dots) + len(repo_str) + len(contrib_str) + len(star_str)))
    loc_dots = make_dots(line_width - (27 + len(loc_str) + len(add_str) + len(del_str)))

    stats_base_delay = 60 + (right_delay_step + 1) * 25
    right_xml.append(header_line(rx, stats_y, stats_title, delay_ms=stats_base_delay))
    right_xml.append(
        f'<text x="{rx}" y="{stats_y + row_lh}" fill="{theme["fg"]}"{row_attrs(stats_base_delay + 25)}>'
        f'<tspan class="cc">. </tspan>'
        f'<tspan class="key">Repos</tspan>:<tspan class="cc">{repo_dots}</tspan>'
        f'<tspan class="value stat">{repo_str}</tspan> '
        f'{{<tspan class="key">Contributed</tspan>: <tspan class="value stat">{contrib_str}</tspan>}} | '
        f'<tspan class="key">Stars</tspan>:<tspan class="cc">{star_dots}</tspan>'
        f'<tspan class="value stat">{star_str}</tspan>'
        f'</text>'
    )
    right_xml.append(
        kv_line(rx, stats_y + row_lh * 2, 'Commits', commit_str, delay_ms=stats_base_delay + 50, bold_val=True)
    )
    right_xml.append(
        f'<text x="{rx}" y="{stats_y + row_lh * 3}" fill="{theme["fg"]}"{row_attrs(stats_base_delay + 75)}>'
        f'<tspan class="cc">. </tspan>'
        f'<tspan class="key">Lines of Code</tspan>:<tspan class="cc">{loc_dots}</tspan>'
        f'<tspan class="value stat">{loc_str}</tspan> '
        f'( <tspan class="addColor stat">{add_str}</tspan><tspan class="addColor stat">++</tspan>, '
        f'<tspan class="delColor stat">{del_str}</tspan><tspan class="delColor stat">--</tspan> )'
        f'</text>'
    )

    lang_xml = ''
    if languages:
        bar_x = rx
        bar_y = stats_y + row_lh * 3 + 14
        bar_w = col_px
        bar_h = 8
        total_pct = sum(float(l['percent']) for l in languages) or 100.0
        rects = []
        cur_x = float(bar_x)
        for i, lang in enumerate(languages):
            seg_w = (bar_x + bar_w - cur_x) if i == len(languages) - 1 else (bar_w * (float(lang['percent']) / total_pct))
            rects.append(
                f'<rect x="{cur_x:.2f}" y="{bar_y}" width="{max(2.0, seg_w):.2f}" height="{bar_h}" fill="{escape(lang["color"])}"/>'
            )
            cur_x += seg_w

        legend_y = bar_y + 25
        legend_items = []
        item_widths = [14.0 + len(f"{lang['name']} {format_lang_pct(lang['percent'])}") * 7.6 for lang in languages]
        total_item_w = sum(item_widths)
        gap = max(12.0, (bar_w - total_item_w) / max(1, len(languages) - 1)) if len(languages) > 1 else 0.0
        ix = float(bar_x)
        for lang, iw in zip(languages, item_widths):
            pct_text = format_lang_pct(lang['percent'])
            legend_items.append(
                f'<circle cx="{ix + 4:.1f}" cy="{legend_y - 4}" r="3.5" fill="{escape(lang["color"])}"/>'
                f'<text x="{ix + 12:.1f}" y="{legend_y}" class="legend">{escape(lang["name"])} <tspan class="muted">{escape(pct_text)}</tspan></text>'
            )
            ix += iw + gap

        bar_group_attr = ' class="anim-bar"' if animations_enabled else ''
        leg_group_attr = ' class="anim-legend"' if animations_enabled else ''
        lang_xml = (
            f'<clipPath id="langBarClip"><rect x="{bar_x}" y="{bar_y}" width="{bar_w}" height="{bar_h}" rx="4"/></clipPath>\n'
            f'<g clip-path="url(#langBarClip)">\n<g{bar_group_attr}>\n' + '\n'.join(rects) + '\n</g>\n</g>\n'
            f'<g{leg_group_attr}>\n' + '\n'.join(legend_items) + '\n</g>\n'
        )

    footer_xml = ''
    if show_footer:
        parts = [
            f'<line x1="{margin_x}" y1="{footer_div_y}" x2="{svg_width - margin_x}" y2="{footer_div_y}" stroke="{theme["divider"]}" stroke-width="1" shape-rendering="crispEdges"/>'
        ]
        if stats_cfg.get('show_color_palette', False):
            swatches = theme.get('palette', [])
            swatch_y = footer_div_y + 13
            for i, col in enumerate(swatches):
                sw_anim = f' class="swatch" style="animation-delay: {i * 180}ms;"' if animations_enabled else ''
                parts.append(
                    f'<rect x="{margin_x + i * 24}" y="{swatch_y}" width="18" height="10" rx="2.5" fill="{escape(col)}"{sw_anim}/>'
                )
        if stats_cfg.get('show_synced_footer', False):
            synced_at = snapshot.get('synced_at') or datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d')
            parts.append(
                f'<text x="{svg_width - margin_x}" y="{footer_div_y + 22}" text-anchor="end" class="footer">synced {escape(synced_at)} UTC</text>'
            )
        footer_xml = '\n'.join(parts) + '\n'

    anim_css = ''
    titlebar_cursor_tspan = ''
    viewport_clip_def = (
        f'<clipPath id="viewportClip"><rect x="0" y="{titlebar_h}" width="{svg_width}" height="{svg_height - titlebar_h}"/></clipPath>\n'
    )
    raster_fill = '#ffffff' if mode == 'dark' else '#000000'
    raster_opacity = '0.026' if mode == 'dark' else '0.018'
    crt_defs = (
        viewport_clip_def
        + '<pattern id="crtRaster" width="4" height="4" patternUnits="userSpaceOnUse">\n'
        + f'  <rect width="4" height="1" fill="{raster_fill}" fill-opacity="{raster_opacity}"/>\n'
        + '</pattern>\n'
    )
    if mode == 'dark':
        crt_defs += (
            '<filter id="crtGlow" x="-10%" y="-10%" width="120%" height="120%">\n'
            '  <feGaussianBlur stdDeviation="1.5" result="blur"/>\n'
            '  <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>\n'
            '</filter>\n'
        )
    scanline_xml = (
        '<g clip-path="url(#viewportClip)">\n'
        f'<rect x="0" y="{titlebar_h}" width="{svg_width}" height="{svg_height - titlebar_h}" fill="url(#crtRaster)"/>\n'
        '</g>\n'
    )
    if animations_enabled:
        scan_travel = (svg_height - titlebar_h) + 60
        swatch_css = ''
        if stats_cfg.get('show_color_palette', False):
            swatch_css = (
                "@keyframes swatchWave { 0%, 100% { opacity: 1; } 50% { opacity: 0.38; } }\n"
                ".swatch { animation: swatchWave 3.2s ease-in-out infinite; }\n"
            )
        anim_css = (
            "@keyframes fadeIn { from { opacity: 0; } to { opacity: 1; } }\n"
            "@keyframes slideIn { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: translateY(0); } }\n"
            "@keyframes cursorBlink { 0%, 49% { opacity: 1; } 50%, 100% { opacity: 0; } }\n"
            "@keyframes windowPulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.48; } }\n"
            "@keyframes barGrow { from { transform: scaleX(0); } to { transform: scaleX(1); } }\n"
            f"@keyframes scanSweep {{ 0% {{ transform: translateY(-52px); opacity: 0; }} 8% {{ opacity: 0.9; }} 90% {{ opacity: 0.9; }} 100% {{ transform: translateY({scan_travel}px); opacity: 0; }} }}\n"
            ".anim-ascii { animation: fadeIn 0.45s ease-out both; }\n"
            ".accent-layer { animation: windowPulse 3.2s ease-in-out infinite; }\n"
            ".scanline { animation: scanSweep 6.4s linear infinite; }\n"
            ".row { animation: slideIn 0.35s ease-out both; }\n"
            ".anim-bar { transform-box: fill-box; transform-origin: 0% 50%; animation: barGrow 0.7s cubic-bezier(0.22, 1, 0.36, 1) 0.28s both; }\n"
            ".anim-legend { animation: fadeIn 0.35s ease-out 0.42s both; }\n"
            + swatch_css
            + f".cursor {{ fill: {theme['accent']}; animation: cursorBlink 1.0s steps(1) infinite; }}\n"
        )
        titlebar_cursor_tspan = '<tspan class="cursor"> ▌</tspan>'
        scan_opacity = '0.11' if mode == 'dark' else '0.09'
        crt_defs += (
            '<linearGradient id="scanGrad" x1="0" y1="0" x2="0" y2="1">\n'
            f'  <stop offset="0%" stop-color="{theme["accent"]}" stop-opacity="0"/>\n'
            f'  <stop offset="50%" stop-color="{theme["accent"]}" stop-opacity="{scan_opacity}"/>\n'
            f'  <stop offset="100%" stop-color="{theme["accent"]}" stop-opacity="0"/>\n'
            '</linearGradient>\n'
        )
        scanline_xml = (
            '<g clip-path="url(#viewportClip)">\n'
            f'<rect x="0" y="{titlebar_h}" width="{svg_width}" height="{svg_height - titlebar_h}" fill="url(#crtRaster)"/>\n'
            f'<rect x="0" y="{titlebar_h}" width="{svg_width}" height="48" fill="url(#scanGrad)" class="scanline"/>\n'
            '</g>\n'
        )

    ascii_g_attr = ' class="anim-ascii"' if animations_enabled else ''
    accent_layer_xml = ''
    if ascii_accent_tspans:
        accent_cls = 'ascii accent-layer' if animations_enabled else 'ascii'
        glow_attr = ' filter="url(#crtGlow)"' if mode == 'dark' else ''
        accent_layer_xml = (
            f'<text x="{ascii_x}" y="{ascii_top}" fill="{theme["accent"]}" class="{accent_cls}"{glow_attr}>\n'
            f"{ascii_accent_tspans}\n"
            "</text>\n"
        )

    win_ctrl_x = svg_width - 96
    win_controls_xml = (
        f'<text x="20" y="21" class="titlebar">&gt;_</text>\n'
        f'<line x1="{win_ctrl_x}" y1="17" x2="{win_ctrl_x + 10}" y2="17" stroke="{theme["muted"]}" stroke-width="1.4" stroke-linecap="round"/>\n'
        f'<rect x="{win_ctrl_x + 28}" y="12" width="9.5" height="9.5" rx="1" fill="none" stroke="{theme["muted"]}" stroke-width="1.35"/>\n'
        f'<path d="M {win_ctrl_x + 56} 12 L {win_ctrl_x + 65.5} 21.5 M {win_ctrl_x + 65.5} 12 L {win_ctrl_x + 56} 21.5" stroke="{theme["muted"]}" stroke-width="1.4" stroke-linecap="round"/>\n'
    )
    mid_div_x = int(round((lx + col_px + rx) / 2))
    col_divider_xml = (
        f'<line x1="{mid_div_x}" y1="{body_top_y - 12}" x2="{mid_div_x}" y2="{content_bottom_y + 4}" '
        f'stroke="{theme["divider"]}" stroke-width="1" stroke-opacity="0.55" shape-rendering="crispEdges"/>\n'
    )

    footer_css = f".footer {{font-size: 12px; fill: {theme['muted']};}}\n" if stats_cfg.get('show_synced_footer', False) else ''
    svg = (
        "<?xml version='1.0' encoding='UTF-8'?>\n"
        f'<svg xmlns="http://www.w3.org/2000/svg" font-family="ConsolasFallback,Consolas,monospace" width="{svg_width}px" height="{svg_height}px" viewBox="0 0 {svg_width} {svg_height}" font-size="15px">\n'
        "<style>\n"
        "@font-face {\n"
        "src: local('Consolas'), local('Consolas Bold');\n"
        "font-family: 'ConsolasFallback';\n"
        "font-display: swap;\n"
        "-webkit-size-adjust: 109%;\n"
        "size-adjust: 109%;\n"
        "}\n"
        ".ascii {font-size: 10px;}\n"
        f".titlebar {{font-size: 12.5px; fill: {theme['muted']};}}\n"
        f".key {{fill: {theme['key']};}}\n"
        f".value {{fill: {theme['value']};}}\n"
        ".stat {font-weight: 600;}\n"
        f".addColor {{fill: {theme['add']};}}\n"
        f".delColor {{fill: {theme['del']};}}\n"
        f".cc {{fill: {theme['dots']};}}\n"
        f".legend {{font-size: 12.5px; fill: {theme['fg']};}}\n"
        f".muted {{fill: {theme['muted']};}}\n"
        + footer_css
        + "text, tspan {white-space: pre;}\n"
        + anim_css
        + "</style>\n"
        "<defs>\n"
        f'<clipPath id="cardClip"><rect width="{svg_width}px" height="{svg_height}px" rx="15"/></clipPath>\n'
        + crt_defs
        + "</defs>\n"
        '<g clip-path="url(#cardClip)">\n'
        f'<rect width="{svg_width}px" height="{svg_height}px" fill="{theme["bg"]}"/>\n'
        f'<rect width="{svg_width}px" height="{titlebar_h}px" fill="{theme["titlebar_bg"]}"/>\n'
        f'<line x1="0" y1="{titlebar_h}" x2="{svg_width}" y2="{titlebar_h}" stroke="{theme["divider"]}" stroke-width="1" shape-rendering="crispEdges"/>\n'
        + win_controls_xml
        + f'<text x="{svg_width // 2}" y="21" text-anchor="middle" class="titlebar">{escape(window_title)}{titlebar_cursor_tspan}</text>\n'
        + f'<g{ascii_g_attr}>\n'
        f'<text x="{ascii_x}" y="{ascii_top}" fill="{theme["fg"]}" class="ascii">\n'
        f"{ascii_base_tspans}\n"
        "</text>\n"
        + accent_layer_xml
        + "</g>\n"
        f'<line x1="{margin_x}" y1="{divider_y}" x2="{svg_width - margin_x}" y2="{divider_y}" stroke="{theme["divider"]}" stroke-width="1" shape-rendering="crispEdges"/>\n'
        + col_divider_xml
        + '\n'.join(left_xml) + "\n"
        + '\n'.join(right_xml) + "\n"
        + lang_xml
        + footer_xml
        + scanline_xml
        + "</g>\n"
        f'<rect x="0.5" y="0.5" width="{svg_width - 1}" height="{svg_height - 1}" rx="15" fill="none" stroke="{theme["divider"]}" stroke-width="1"/>\n'
        "</svg>\n"
    )
    ET.fromstring(svg.encode('utf-8'))
    return svg


def render_readme(config, snapshot):
    """Generate README.md with dark/light SVG and auto-updated clickable repo links."""
    lines = [
        '<div align="center">',
        '  <picture>',
        '    <source media="(prefers-color-scheme: dark)" srcset="dark_mode.svg">',
        '    <img alt="MikeWise GitHub Profile Terminal" src="light_mode.svg">',
        '  </picture>',
    ]
    watcher_cfg = config.get('repo_watcher', {})
    if watcher_cfg.get('show_readme_links', True):
        max_repos = int(watcher_cfg.get('max_readme_repos', 4))
        links = []
        for item in snapshot.get('public_repos', [])[:max_repos]:
            if item.get('url'):
                stars = f" ★ {item['stars']}" if item.get('stars', 0) > 0 else ''
                links.append(f'<a href="{escape(item["url"])}"><code>{escape(item["display_name"])}</code></a>{stars}')
        if links:
            lines.append('')
            lines.append('  <p><sub><strong>Latest Repositories:</strong> ' + ' &nbsp;·&nbsp; '.join(links) + '</sub></p>')
    lines.append('</div>')
    return '\n'.join(lines) + '\n'


def main():
    global HEADERS, USER_NAME, OWNER_ID
    parser = argparse.ArgumentParser(description='Rebuild profile SVGs and README.md from profile.json.')
    parser.add_argument(
        '--local',
        action='store_true',
        help='Rebuild locally from profile.json + ascii_art.txt without calling GitHub API.',
    )
    parser.add_argument(
        '--force',
        action='store_true',
        help='Bypass change-detection short-circuit and force a full rebuild.',
    )
    args = parser.parse_args()

    config = json.loads(CONFIG_PATH.read_text(encoding='utf-8'))
    ascii_lines = ASCII_PATH.read_text(encoding='utf-8').splitlines()
    USER_NAME = os.environ.get('USER_NAME') or config.get('username', 'MikeWIseX0')
    stats_cfg = config['stats_section']
    config_hash = compute_config_hash()
    today_utc_date = datetime.datetime.now(datetime.timezone.utc).date()
    today_utc = today_utc_date.isoformat()

    try:
        token = os.environ.get('ACCESS_TOKEN')
        if args.local or not token:
            created_str = stats_cfg.get('account_created', '2022-11-12')
            created_dt = datetime.date.fromisoformat(created_str[:10])
            age_str = elapsed_ymd(created_dt, today_utc_date)
            snapshot = load_snapshot(config)
            mode_note = 'local (preserved snapshot stats)'
        else:
            HEADERS = {'Authorization': f'bearer {token}'}
            prev_snapshot = load_snapshot(config) if SNAPSHOT_PATH.exists() else {}
            needs_local_rebuild = (
                args.force
                or not SNAPSHOT_PATH.exists()
                or prev_snapshot.get('synced_at') != today_utc
                or prev_snapshot.get('config_hash') != config_hash
                or not (BASE_DIR / 'dark_mode.svg').exists()
                or not (BASE_DIR / 'light_mode.svg').exists()
                or not README_PATH.exists()
            )
            if not needs_local_rebuild:
                remote_fingerprint = fetch_remote_fingerprint()
                if prev_snapshot.get('remote_fingerprint') == remote_fingerprint:
                    print(f"No updates detected ({sum(QUERY_COUNT.values())} GraphQL call) — skipping rebuild.")
                    return

            OWNER_ID, acc_date, all_nodes = fetch_user_and_repos()
            remote_fingerprint = fingerprint_from_nodes(all_nodes)
            created_dt = datetime.date.fromisoformat(acc_date[:10])
            age_str = elapsed_ymd(created_dt, today_utc_date)

            user_lower = USER_NAME.lower()
            owner_nodes = [
                n for n in all_nodes
                if (n.get('owner') or {}).get('login', '').lower() == user_lower
            ]

            exclude_forks = bool(stats_cfg.get('exclude_forks', True))
            exclude_profile_repo = bool(stats_cfg.get('exclude_profile_repo', True))
            contributed_requires_commits = bool(stats_cfg.get('contributed_requires_commits', True))

            filtered_owner = [
                n for n in owner_nodes
                if not (exclude_forks and n['isFork'])
                and not (exclude_profile_repo and n['name'].lower() == user_lower)
            ]
            filtered_contrib = [
                n for n in all_nodes
                if not (exclude_profile_repo and n['name'].lower() == user_lower)
            ]

            commits, loc_add, loc_del, loc_total, contributed_with_commits = cache_builder(
                filtered_contrib, CACHE_COMMENT_LINES
            )
            contrib_count = contributed_with_commits if contributed_requires_commits else len(filtered_contrib)
            languages = aggregate_languages(filtered_owner, int(stats_cfg.get('max_languages', 4)))
            public_repos = build_public_repos(config, owner_nodes)

            snapshot = {
                'repos': len(filtered_owner),
                'contrib': contrib_count,
                'stars': sum(int(n.get('stargazerCount', 0)) for n in filtered_owner),
                'commits': commits,
                'loc_add': loc_add,
                'loc_del': loc_del,
                'loc_total': loc_total,
                'languages': languages,
                'public_repos': public_repos,
                'synced_at': today_utc,
                'config_hash': config_hash,
                'remote_fingerprint': remote_fingerprint,
            }
            save_snapshot(snapshot)
            api_calls = sum(QUERY_COUNT.values())
            mode_note = f"live GitHub GraphQL ({api_calls} API {'call' if api_calls == 1 else 'calls'})"

        (BASE_DIR / 'dark_mode.svg').write_text(
            render_svg(config, ascii_lines, 'dark', age_str, snapshot), encoding='utf-8', newline='\n'
        )
        (BASE_DIR / 'light_mode.svg').write_text(
            render_svg(config, ascii_lines, 'light', age_str, snapshot), encoding='utf-8', newline='\n'
        )
        README_PATH.write_text(render_readme(config, snapshot), encoding='utf-8', newline='\n')
        print(f'Rebuilt dark_mode.svg, light_mode.svg, and README.md [{mode_note}]')
    finally:
        _reset_https_conn()


if __name__ == '__main__':
    main()
