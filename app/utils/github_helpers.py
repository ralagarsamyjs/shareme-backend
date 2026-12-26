from pathlib import Path
import logging

from typing import Optional
logger = logging.getLogger(__name__)

# Mapping of commit prefixes to repository name patterns
# Add new mappings as you discover them in the manifest
COMMIT_PREFIX_TO_REPO = {
    'cedmcpc': 'cpg-utils-cpc',
    # Add more as needed
}

def extract_repo_name(url: str) -> str:
    """Extract repository name from Git URL"""
    # Remove protocol and auth
    url = url.replace('https://', '').replace('http://', '').replace('git://', '')
    url = url.replace('git@', '')
    
    # Get last part of path
    parts = url.rstrip('/').split('/')
    return parts[-1] if parts else url


def match_commit_to_repo(repo_url: str, commit_prefix: str) -> bool:
    """Check if commit prefix matches this repository using mapping table and fuzzy matching"""
    repo_name = extract_repo_name(repo_url).lower()
    prefix = commit_prefix.lower()
    
    # 1. Check explicit mapping first (most reliable)
    if prefix in COMMIT_PREFIX_TO_REPO:
        mapped_name = COMMIT_PREFIX_TO_REPO[prefix].lower()
        if mapped_name in repo_name or repo_name in mapped_name:
            return True
    
    # 2. Exact match
    if prefix == repo_name:
        return True
    
    # 3. Partial match
    if prefix in repo_name or repo_name in prefix:
        return True
    
    # 4. Match without hyphens/underscores (fallback)
    normalized_prefix = prefix.replace('-', '').replace('_', '')
    normalized_repo = repo_name.replace('-', '').replace('_', '')
    
    if normalized_prefix in normalized_repo or normalized_repo in normalized_prefix:
        return True
    
    return False


def parse_manifest_for_component(manifest_file: str, manifest_path: Path, component: str) -> Optional[list[dict]]:
    """
    Parse rootfs manifest to extract all Git repository URLs and commits for a component.
    
    Returns:
        list of dicts with 'repo_url' and 'commit_hash', or None if not found
    """
    try:
        # manifest_file_fullpath = manifest_path / manifest_file
        # if not manifest_file_fullpath.is_file():
        #     logger.error(f"Manifest file not found: {manifest_file_fullpath}")
        #     return None
        
        with open(manifest_path / manifest_file, 'r') as f:
            lines = f.readlines()
        
        # Step 1: Find the component line
        for line in lines[1:]:  # Skip header
            if not line.strip():
                continue
            
            parts = line.split()
            if len(parts) < 6:
                continue
            
            package_name = parts[0]
            recipe_name = parts[3]

            # Rootfs manifest component identifiers usually map to Recipe (column 4),
            # while some callers may still pass the package name (column 1).
            if component.lower() not in {recipe_name.lower(), package_name.lower()}:
                continue
            
            # Found the component!
            logger.info(
                f"Found component {component} in manifest (package={package_name}, recipe={recipe_name})"
            )
            
            # Step 2: Extract everything after Recipe (column 4 onwards)
            # Format: Package Arch Version Recipe [URLs...] [Commits...]
            remaining = parts[4:]
            
            # Step 3: Separate URLs from commit info
            urls = []
            commits = []
            
            for part in remaining:
                # Is it a URL? (contains ://)
                if '://' in part:
                    urls.append(part)
                # Is it commit info? (has = or looks like a hash)
                elif '=' in part or part == "INVALID":
                    commits.append(part)
                # Might be a standalone 40-character hash
                elif len(part) == 40 and all(c in '0123456789abcdef' for c in part.lower()):
                    commits.append(part)
            
            logger.debug(f"URLs found: {urls}")
            logger.debug(f"Commits found: {commits}")
            
            # Step 4: Filter to only Git repos (GitHub, Gerrit, Qt)
            git_repos = []
            for url in urls:
                # Keep GitHub, Gerrit, and other git:// repos
                # Skip: artifactory, http downloads
                if any(x in url for x in ['github.com', 'gerrit', 'git://', 'code.qt.io', 'rdkgerrithub']):
                    # Skip artifactory even if it appears
                    if 'artifactory' not in url:
                        git_repos.append(url)
            
            if not git_repos:
                logger.warning(f"No Git repositories found for {component}")
                return None
            
            logger.debug(f"Git repos after filtering: {git_repos}")
            
            # Step 5: Match commits to repositories with smart prefix matching
            results = []
            available_commits = commits.copy()
            matched_commits = []

            # First pass: Try smart prefix matching
            for repo_url in git_repos:
                repo_name = extract_repo_name(repo_url)
                repo_type = detect_repo_type(repo_url)  # ← Add this
                
                for commit_str in available_commits:
                    if commit_str == "INVALID" or commit_str in matched_commits:
                        continue
                    
                    if '=' in commit_str:
                        prefix, hash_val = commit_str.split('=', 1)
                        if match_commit_to_repo(repo_url, prefix):
                            results.append({
                                'repo_url': repo_url,
                                'commit_hash': hash_val,
                                'package': package_name,
                                'repo_type': repo_type,  # ← Add this
                            })
                            matched_commits.append(commit_str)
                            logger.info(f"Matched {repo_name} (prefix '{prefix}'): {hash_val}")
                            break

            # Second pass: Assign remaining commits by position
            unmatched_repos = [url for url in git_repos 
                   if not any(r['repo_url'] == url for r in results)]
            unmatched_commits = [c for c in available_commits 
                     if c not in matched_commits and c != "INVALID"]

            # Match repos with commits (up to the number of commits available)
            for repo_url, commit_str in zip(unmatched_repos, unmatched_commits):
                repo_name = extract_repo_name(repo_url)
                repo_type = detect_repo_type(repo_url)
                
                # Skip INVALID commits
                if commit_str == "INVALID":
                    logger.info(f"Skipping {repo_name}: commit marked as INVALID")
                    continue
                
                if '=' in commit_str:
                    prefix, hash_val = commit_str.split('=', 1)
                else:
                    hash_val = commit_str
                
                results.append({
                    'repo_url': repo_url,
                    'commit_hash': hash_val,
                    'package': package_name,
                    'repo_type': repo_type,
                })
                logger.info(f"Matched {repo_name} (position): {hash_val}")

            # Handle remaining repos with no commits - SKIP them
            remaining_repos = unmatched_repos[len(unmatched_commits):]
            if remaining_repos:
                logger.info(f"Skipping {len(remaining_repos)} repos without commit hashes: {[extract_repo_name(url) for url in remaining_repos]}")

            # for repo_url in remaining_repos:
            #     repo_name = extract_repo_name(repo_url)
            #     repo_type = detect_repo_type(repo_url)
                
            #     results.append({
            #         'repo_url': repo_url,
            #         'commit_hash': None,  # No commit - will clone HEAD
            #         'package': package_name,
            #         'repo_type': repo_type,
            #     })
            #     logger.info(f"Matched {repo_name} (position): No commit hash - will use HEAD")

            if not results:
                return None

            return results
        
        logger.warning(f"Component {component} not found in manifest")
        return None
        
    except Exception as e:
        logger.error(f"Error parsing manifest: {e}")
        return None


def detect_repo_type(url: str) -> str:
    """
    Detect repository type from URL.
    
    Returns:
        'rdkcentral' if public rdkcentral repo
        'rdke' if private rdk-e repo
        'other' for gerrit, qt.io, etc.
    """
    url_lower = url.lower()
    
    if 'rdkcentral' in url_lower or 'github.com/rdkcentral' in url_lower:
        return 'rdkcentral'
    elif 'rdk-e' in url_lower or 'git@github.com/rdk-e' in url_lower or 'entos-xe' in url_lower:
        return 'rdke'
    else:
        return 'other'


def normalize_git_url(url: str) -> str:
    """
    Normalize Git URL by removing git@ prefix.
    
    Examples:
        https://git@github.com/rdk-e/repo -> https://github.com/rdk-e/repo
        https://github.com/rdkcentral/repo -> https://github.com/rdkcentral/repo
    """
    return url.replace("https://git@", "https://")


def build_authenticated_url(url: str, token: Optional[str], username: Optional[str] = None) -> str:
    """
    Build authenticated GitHub URL by injecting token.
    
    Args:
        url: Git repository URL (should be normalized first)
        token: GitHub personal access token (optional)
        username: Optional GitHub username for username+PAT auth
    
    Returns:
        Authenticated URL if token provided, otherwise original URL
    """
    if not token or not url.startswith("https://"):
        return url
    
    # Use username + PAT password format so Git does not prompt for password
    # in non-interactive worker execution. If username is omitted, use the
    # GitHub-recommended x-access-token user for PAT auth.
    auth_user = username or "x-access-token"
    return url.replace("https://", f"https://{auth_user}:{token}@")


def get_clone_url(
    repo_url: str,
    repo_type: str,
    token_rdkcentral: Optional[str],
    token_rdke: Optional[str],
    username_rdkcentral: Optional[str] = None,
    username_rdke: Optional[str] = None,
) -> str:
    """
    Prepare repository URL for cloning with appropriate authentication.
    
    Args:
        repo_url: Original repository URL from manifest
        repo_type: Type of repo ('rdkcentral', 'rdke', 'other')
        token_rdkcentral: Token for rdkcentral repos
        token_rdke: Token for rdk-e repos
        username_rdkcentral: Optional username for rdkcentral repos
        username_rdke: Optional username for rdk-e repos
    
    Returns:
        URL ready for git clone command
    """
    # Normalize URL
    normalized_url = normalize_git_url(repo_url)
    
    # Select appropriate token based on repo type
    if repo_type == 'rdkcentral':
        token = token_rdkcentral
        username = username_rdkcentral
    elif repo_type == 'rdke':
        token = token_rdke
        username = username_rdke
    else:
        token = None  # gerrit, qt.io - use .netrc or no auth
        username = None
    
    # Build authenticated URL
    return build_authenticated_url(normalized_url, token, username)