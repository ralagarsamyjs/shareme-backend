from dataclasses import dataclass
import os
import re, shutil, subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
import time
import requests

from app.config import get_settings

from app.models.user import userInfo

from app.utils.incident_paths import get_user_scoped_identifier_path
from app.utils.github_helpers import parse_manifest_for_component, get_clone_url, normalize_git_url

from app.core.github.indexing_handler import IndexingHandler, extract_target_files_from_impacted_components


import logging
logger = logging.getLogger(__name__)


def normalize_url(value: str) -> str:
    return value.strip().strip('"').strip("'").rstrip("/")


def normalize_remote_url_for_compare(url: str) -> str:
    normalized = normalize_url(url)
    normalized = normalize_git_url(normalized)
    normalized = re.sub(r"^https://[^/@]+@", "https://", normalized)
    return normalized


def redact_url_credentials(value: str) -> str:
    return re.sub(r"https://[^@\s]+@", "https://***@", value)


def sanitize_git_error(stderr: str) -> str:
    return redact_url_credentials(stderr or "")


def can_reuse_existing_clone(clone_path: Path, repo_url: str, commit_hash: str) -> tuple[bool, str]:
    if not clone_path.exists() or not (clone_path / ".git").exists():
        return False, "missing_git_checkout"

    remote_result = subprocess.run(
        ["git", "-C", str(clone_path), "remote", "get-url", "origin"],
        check=False,
        capture_output=True,
        text=True,
    )
    if remote_result.returncode != 0:
        return False, "remote_lookup_failed"

    existing_remote = normalize_remote_url_for_compare(remote_result.stdout)
    expected_remote = normalize_remote_url_for_compare(repo_url)
    if existing_remote != expected_remote:
        return False, "origin_mismatch"

    if commit_hash and commit_hash != "INVALID":
        head_result = subprocess.run(
            ["git", "-C", str(clone_path), "rev-parse", "HEAD"],
            check=False,
            capture_output=True,
            text=True,
        )
        if head_result.returncode != 0:
            return False, "head_lookup_failed"

        current_commit = (head_result.stdout or "").strip()
        if current_commit != commit_hash:
            return False, "commit_mismatch"

    return True, "already_current"


def check_embedding_backend_ready(
    provider: str,
    embedding_url: str,
    model_name: str,
    api_key: Optional[str] = None,
    deployment_id: Optional[str] = None,
    api_version: Optional[str] = None,
    timeout_seconds: float = 2.0,
) -> Tuple[bool, str]:
    provider_name = (provider or "").strip().lower()
    base_url = normalize_url(embedding_url)

    if provider_name == "ollama":
        health_url = f"{base_url}/api/tags"

        try:
            response = requests.get(health_url, timeout=timeout_seconds)
        except requests.Timeout:
            return False, "Embedding backend timeout: Ollama is not reachable. Verify the Ollama service is running."
        except requests.RequestException as exc:
            return False, f"Embedding backend unavailable: {exc}"

        if response.status_code >= 400:
            return False, f"Embedding backend unavailable: Ollama health check failed with HTTP {response.status_code}."

        # Ensure model endpoint is also responsive before expensive repository traversal.
        try:
            probe_response = requests.post(
                f"{base_url}/api/embeddings",
                json={"model": model_name, "prompt": "ping"},
                timeout=timeout_seconds,
            )
        except requests.Timeout:
            return False, "Embedding backend timeout: Ollama embedding endpoint timed out."
        except requests.RequestException as exc:
            return False, f"Embedding backend unavailable: {exc}"

        if probe_response.status_code >= 400:
            return False, (
                "Embedding backend unavailable: "
                f"Ollama embedding probe failed with HTTP {probe_response.status_code}."
            )
        return True, ""

    if provider_name == "azure-deployment":
        if not api_key or not deployment_id or not api_version:
            return False, "Embedding backend unavailable: missing Azure embedding configuration (api_key/deployment_id/api_version)."

        probe_url = f"{base_url}/openai/deployments/{deployment_id}/embeddings"
        headers = {
            "api-key": api_key,
            "Content-Type": "application/json",
        }
        payload = {
            "input": "ping",
            "model": model_name,
        }

        try:
            probe_response = requests.post(
                probe_url,
                params={"api-version": api_version},
                headers=headers,
                json=payload,
                timeout=timeout_seconds,
            )
        except requests.Timeout:
            return False, "Embedding backend timeout: Azure embedding endpoint timed out."
        except requests.RequestException as exc:
            return False, f"Embedding backend unavailable: {exc}"

        if probe_response.status_code >= 400:
            return False, (
                "Embedding backend unavailable: "
                f"Azure embedding probe failed with HTTP {probe_response.status_code}."
            )
        return True, ""

    return False, f"Embedding backend unavailable: unsupported provider '{provider_name}'."


def downloader_emit(step: str, message: str, pct: int, progress_callback: Optional[Callable[[str, str, int], None]]) -> None:
    if progress_callback is not None:
        try:
            progress_callback(step, message, pct)
        except Exception as _cb_exc:
            logger.debug("progress_callback raised (ignored): %s", _cb_exc)


def get_image_type(imagename: str) -> str:
    # Extract image type from imagename, e.g., "DEV" from "XUSHTC11MWR_DEV_rel-12613_20260120064608_8.5.1.0B1-dbg.rootfs.tar.gz"
    parts = imagename.split("_")
    if len(parts) < 2:
        return "unknown"
    # Scan all parts for the type
    for part in parts:
        base = part.split(".")[0]
        if base in ("DEV", "DEV-signed"):
            logger.info("Extracted image type from imagename: %s", base)
            return "dbg"
        elif base in ("PROD", "PROD-signed"):
            logger.info("Extracted image type from imagename: %s", base)
            return "prod"
        elif base in ("PRODLOG", "PRODLOG-signed"):
            logger.info("Extracted image type from imagename: %s", base)
            return "prodlog"
    logger.info("Extracted image type from imagename: unknown")
    return "unknown"


def downloader_get_rootfs_manifest_details_from_file(filename: str) -> Dict[str, Any]:
    # Extract imagename from filename, e.g. "XUSHTC11MWR_DEV_rel-12613_20260120064608_8.5.1.0B1-dbg.rootfs.tar.gz" → "XUSHTC11MWR_DEV_rel-12613_20260120064608_8.5.1.0B1"
    if not filename.endswith(".rootfs.manifest"):
        logger.warning("Filename does not match expected debug rootfs pattern: %s", filename)
        imagename = filename.rsplit(".rootfs.manifest", 1)[0]
    else:
        imagename = filename.rsplit(".rootfs.manifest", 1)[0]

    config = PortalConfig.from_settings()
    if config.github_download_path is None:
        logger.error("GITHUB_DOWNLOAD_PATH is not configured")
        raise ValueError("GITHUB_DOWNLOAD_PATH is required in configuration")
    
    image_type = get_image_type(imagename)
    rootfs_manifest_path = Path(config.github_download_path) / f"{imagename}" / f"{image_type}"

    return {
        "imagename": imagename,
        "image_type": image_type,
        "rootfs_manifest_file": filename,
        "rootfs_manifest_path": rootfs_manifest_path,
    }


def portal_downloader_download_sourcecode(
                            identifier: str,
                            components: list[str],
                            rootfs_manifest_file: str,
                            owner_identifier: str,
                            progress_callback: Optional[Callable[[str, str, int], None]] = None) -> Optional[list[Path]]:
        
    logger.info(f"Starting GitHub download for identifier={identifier}, components={components}, rootfs_manifest_file={rootfs_manifest_file}, owner_identifier={owner_identifier}")
    
    if not components:
        logger.error("No components specified")
        downloader_emit("error", "No components specified", 0, progress_callback)
        return None
    
    try:
        downloader_emit("initializing", f"Starting GitHub source download for {len(components)} component(s)", 5, progress_callback)
        
        # Create identifier path
        identifier_path = get_user_scoped_identifier_path(
            identifier=identifier,
            base_path=get_settings().github_identifier_path,
            owner_identifier=owner_identifier,
        )
        identifier_path.mkdir(parents=True, exist_ok=True)
        
        downloader_emit("parsing_manifest", f"Parsing manifest from {rootfs_manifest_file}", 10, progress_callback)

        rootfs_manifest_details = downloader_get_rootfs_manifest_details_from_file(rootfs_manifest_file)
        if rootfs_manifest_details is None:
            logger.error(f"Failed to get rootfs manifest details from file: {rootfs_manifest_file}")
            downloader_emit("error", f"Failed to parse rootfs manifest file: {rootfs_manifest_file}", 10, progress_callback)
            return None
        
        rootfs_manifest_path = rootfs_manifest_details["rootfs_manifest_path"]
        rootfs_manifest_file = rootfs_manifest_details["rootfs_manifest_file"]
        
        # First pass: count total repos across all components
        total_repos = 0
        component_manifests = {}
        for component_name in components:
            component_name = component_name.strip()
            logger.info(f"Parsing manifest for component: {component_name}")
            manifest_info = parse_manifest_for_component(rootfs_manifest_file, rootfs_manifest_path, component_name)
            if manifest_info:
                component_manifests[component_name] = manifest_info
                total_repos += len(manifest_info)
        
        if total_repos == 0:
            logger.error(f"No valid components found for {components}")
            downloader_emit("error", f"No valid components found in manifest", 10, progress_callback)
            return None
        
        logger.info(f"Found {total_repos} total repos across {len(component_manifests)} components")
        
        # Progress range for cloning: 10% to 95% (85% total)
        # Divide evenly among all repos
        progress_per_repo = 85 / total_repos
        current_repo_index = 0
        downloaded_files = []
        max_clone_attempts = 3
        settings = get_settings()
        tokenRdkcentral = settings.rdkcentral_repos_access_token or settings.github_token_rdkcentral
        tokenRdke = settings.rdke_repos_access_token or settings.github_token_rdke
        usernameRdkcentral = settings.rdkcentral_repos_access_username
        usernameRdke = settings.rdke_repos_access_username
        hasLoggedRdkeTokenWarning = False
        hasLoggedRdkcentralTokenWarning = False
        
        # Process each component
        for comp_idx, component_name in enumerate(components):
            component_name = component_name.strip()
            manifest_info = component_manifests.get(component_name)
            
            if not manifest_info:
                logger.warning(f"Could not find component {component_name} in manifest, skipping")
                downloader_emit("skipping_component", f"Component {component_name} not found in manifest", int(10 + current_repo_index * progress_per_repo), progress_callback)
                continue
            
            logger.info(f"Processing component {comp_idx + 1}/{len(component_manifests)}: {component_name} ({len(manifest_info)} repo(s))")
            
            # Process each repo in this component
            for idx, repo_info in enumerate(manifest_info):
                repo_url = repo_info['repo_url']
                commit_hash = repo_info['commit_hash']
                repo_type = repo_info['repo_type']
                
                logger.info(f"Found {component_name} repo {idx+1}/{len(manifest_info)}: {repo_url} (type: {repo_type}), commit={commit_hash}")
                
                # Calculate progress for this repo
                # 80% of the repo's progress goes to cloning, 20% to checkout
                repo_start_pct = int(10 + current_repo_index * progress_per_repo)
                clone_end_pct = int(repo_start_pct + progress_per_repo * 0.8)
                checkout_end_pct = int(repo_start_pct + progress_per_repo)
                
                downloader_emit("processing_component", f"Processing {component_name} (repo {idx+1}/{len(manifest_info)})", repo_start_pct, progress_callback)
                
                # Create directory structure
                if len(manifest_info) > 1:
                    component_dir = identifier_path /"sources"/ component_name
                    component_dir.mkdir(parents=True, exist_ok=True)
                    clone_path = component_dir / f"repo{idx+1}"
                else:
                    clone_path = identifier_path /"sources"/ component_name

                can_reuse_clone, reuse_reason = can_reuse_existing_clone(
                    clone_path=clone_path,
                    repo_url=repo_url,
                    commit_hash=commit_hash,
                )
                if can_reuse_clone:
                    logger.info(
                        "Reusing existing clone for %s at %s (reason=%s)",
                        repo_url,
                        clone_path,
                        reuse_reason,
                    )
                    downloader_emit(
                        "cloning_repo",
                        f"Using existing clone for {component_name} ({current_repo_index + 1}/{total_repos})",
                        clone_end_pct,
                        progress_callback,
                    )
                    if commit_hash and commit_hash != "INVALID":
                        downloader_emit(
                            "checking_out",
                            f"Checked out commit {commit_hash[:8]} for {component_name}",
                            checkout_end_pct,
                            progress_callback,
                        )
                    downloaded_files.append(clone_path)
                    current_repo_index += 1
                    continue

                # Existing checkout is absent or stale; prepare a clean clone path.
                if clone_path.exists():
                    logger.info(
                        "Refreshing clone for %s at %s because existing checkout cannot be reused (%s)",
                        repo_url,
                        clone_path,
                        reuse_reason,
                    )
                    shutil.rmtree(clone_path, ignore_errors=True)
                
                # Warn once before clone attempts if tokens are not configured.
                if repo_type == "rdke" and not tokenRdke and not hasLoggedRdkeTokenWarning:
                    logger.warning(
                        "No GitHub token configured for rdk-e repositories. "
                        "Set rdke_repos_access_token or github_token_rdke in environment to clone private repos."
                    )
                    hasLoggedRdkeTokenWarning = True
                if repo_type == "rdkcentral" and not tokenRdkcentral and not hasLoggedRdkcentralTokenWarning:
                    logger.warning(
                        "No GitHub token configured for rdkcentral repositories. "
                        "Set rdkcentral_repos_access_token or github_token_rdkcentral in environment if private access is required."
                    )
                    hasLoggedRdkcentralTokenWarning = True

                # Get authenticated URL using helper
                authenticated_url = get_clone_url(
                    repo_url=repo_url,
                    repo_type=repo_type,
                    token_rdkcentral=tokenRdkcentral,
                    token_rdke=tokenRdke,
                    username_rdkcentral=usernameRdkcentral,
                    username_rdke=usernameRdke,
                )
                selectedToken = ""
                selectedUsername = ""
                if repo_type == "rdkcentral":
                    selectedToken = tokenRdkcentral
                    selectedUsername = usernameRdkcentral
                elif repo_type == "rdke":
                    selectedToken = tokenRdke
                    selectedUsername = usernameRdke

                authMode = "none"
                if selectedToken:
                    authMode = "username+pat" if selectedUsername else "x-access-token+pat"

                logger.info("Authenticated URL prepared for %s (auth_mode=%s)", repo_url, authMode)

                clone_url_candidates = [authenticated_url]
                normalized_url = normalize_git_url(repo_url)
                if repo_type == "rdkcentral" and normalized_url not in clone_url_candidates:
                    logger.info(f"Adding normalized URL as fallback for cloning: {normalized_url}")
                    # Public repos can clone without token; fallback avoids token/proxy auth edge cases.
                    clone_url_candidates.append(normalized_url)

                if not commit_hash or commit_hash == "INVALID":
                    logger.error(
                        "Commit-only clone mode requires a valid commit hash; skipping %s for component %s",
                        repo_url,
                        component_name,
                    )
                    downloader_emit(
                        "clone_failed",
                        f"Commit hash missing/invalid for {component_name}; skipping repository",
                        clone_end_pct,
                        progress_callback,
                    )
                    current_repo_index += 1
                    continue
                
                # Clone repository
                downloader_emit("cloning_repo", f"Cloning {component_name} from {repo_type} ({current_repo_index + 1}/{total_repos})", clone_end_pct, progress_callback)
                logger.info(f"Cloning {repo_url} to {clone_path}")

                clone_result = None
                clone_ok = False
                clone_stderr = ""
                selected_clone_url = authenticated_url
                used_commit_direct_fetch = False
                for attempt in range(1, max_clone_attempts + 1):
                    # Remove any partial clone before retrying.
                    if clone_path.exists():
                        shutil.rmtree(clone_path, ignore_errors=True)

                    for clone_url in clone_url_candidates:
                        selected_clone_url = clone_url
                        init_result = subprocess.run(
                            ["git", "init", str(clone_path)],
                            check=False,
                            capture_output=True,
                            text=True,
                        )
                        if init_result.returncode != 0:
                            clone_result = init_result
                            clone_ok = False
                            clone_stderr = sanitize_git_error((init_result.stderr or "").strip())
                        else:
                            remote_result = subprocess.run(
                                ["git", "-C", str(clone_path), "remote", "add", "origin", clone_url],
                                check=False,
                                capture_output=True,
                                text=True,
                            )
                            if remote_result.returncode != 0:
                                clone_result = remote_result
                                clone_ok = False
                                clone_stderr = sanitize_git_error((remote_result.stderr or "").strip())
                            else:
                                fetch_command = ["git", "-C", str(clone_path), "fetch", "--depth", "1", "origin", commit_hash]
                                if attempt > 1:
                                    fetch_command = ["git", "-C", str(clone_path), "fetch", "--depth", "1", "--filter=blob:none", "origin", commit_hash]

                                fetch_result = subprocess.run(
                                    fetch_command,
                                    check=False,
                                    capture_output=True,
                                    text=True,
                                )
                                if fetch_result.returncode != 0:
                                    clone_result = fetch_result
                                    clone_ok = False
                                    clone_stderr = sanitize_git_error((fetch_result.stderr or "").strip())
                                else:
                                    checkout_fetch_head_result = subprocess.run(
                                        ["git", "-C", str(clone_path), "checkout", "--detach", "FETCH_HEAD"],
                                        check=False,
                                        capture_output=True,
                                        text=True,
                                    )
                                    clone_result = checkout_fetch_head_result
                                    clone_ok = checkout_fetch_head_result.returncode == 0 and clone_path.exists() and (clone_path / ".git").exists()
                                    clone_stderr = sanitize_git_error((checkout_fetch_head_result.stderr or "").strip())
                                    if clone_ok:
                                        used_commit_direct_fetch = True

                        if clone_ok:
                            logger.info("Clone succeeded for %s on attempt %s", repo_url, attempt)
                            break

                        logger.warning(
                            "Clone attempt %s/%s failed for %s via %s (returncode=%s). stderr=%s",
                            attempt,
                            max_clone_attempts,
                            repo_url,
                            "authenticated URL" if clone_url == authenticated_url else "plain URL",
                            clone_result.returncode,
                            sanitize_git_error(clone_stderr),
                        )

                    if clone_ok:
                        break

                    if attempt < max_clone_attempts:
                        backoff_seconds = attempt * 2
                        logger.info("Retrying clone for %s after %s seconds", repo_url, backoff_seconds)
                        time.sleep(backoff_seconds)

                if not clone_ok:
                    logger.error(
                        "Clone failed for %s -> %s (returncode=%s, mode=%s). stderr=%s",
                        repo_url,
                        clone_path,
                        clone_result.returncode if clone_result is not None else "unknown",
                        "authenticated URL" if selected_clone_url == authenticated_url else "plain URL",
                        sanitize_git_error(clone_stderr),
                    )
                    downloader_emit(
                        "clone_failed",
                        f"Clone failed for {component_name}: {sanitize_git_error(clone_stderr) or 'unknown git error'}",
                        clone_end_pct,
                        progress_callback,
                    )
                    current_repo_index += 1
                    continue

                logger.info(f"Successfully cloned {repo_url} to {clone_path}")
                
                # Checkout specific commit if provided
                if commit_hash and commit_hash != "INVALID" and not used_commit_direct_fetch:
                    downloader_emit("checking_out", f"Checking out commit {commit_hash[:8]} for {component_name}", checkout_end_pct, progress_callback)
                    logger.info(f"Checking out commit {commit_hash}")
                    checkout_result = subprocess.run(
                        ["git", "-C", str(clone_path), "checkout", commit_hash],
                        check=False,
                        capture_output=True,
                        text=True,
                    )
                    if checkout_result.returncode != 0:
                        logger.error(
                            "Checkout failed for %s at %s (returncode=%s). stderr=%s",
                            commit_hash,
                            clone_path,
                            checkout_result.returncode,
                            sanitize_git_error((checkout_result.stderr or "").strip()),
                        )
                        downloader_emit(
                            "checkout_failed",
                            f"Checkout failed for {component_name}: {sanitize_git_error((checkout_result.stderr or 'unknown git error').strip())}",
                            checkout_end_pct,
                            progress_callback,
                        )
                        current_repo_index += 1
                        continue

                    logger.info(f"Checked out commit {commit_hash}")
                elif commit_hash and commit_hash != "INVALID" and used_commit_direct_fetch:
                    downloader_emit("checking_out", f"Checked out commit {commit_hash[:8]} for {component_name}", checkout_end_pct, progress_callback)
                    logger.info("Repository %s prepared directly at commit %s", repo_url, commit_hash)
                else:
                    logger.info(f"No commit hash - using HEAD (default branch)")
                
                downloaded_files.append(clone_path)
                current_repo_index += 1
        
        if not downloaded_files:
            logger.error(f"No repositories were successfully cloned")
            downloader_emit("error", f"No repositories cloned successfully", 95, progress_callback)
            return None
        
        logger.info(f"GitHub download completed for {len(downloaded_files)} repositories")
        downloader_emit("complete", f"GitHub download completed successfully for {len(downloaded_files)} repo(s)", 100, progress_callback)
        return downloaded_files
        
    except Exception as e:
        logger.error(f"GitHub download failed for identifier={identifier}, components={components}: {e}")
        downloader_emit("error", f"GitHub download failed: {str(e)}", 0, progress_callback)
        return None


def portal_downloader_read_component_sourcecode(
    identifier: str,
    component_name: str,
    source_file: str,
    function_name: str,
    line_no: str,
    owner_identifier: str
) -> Dict[str, Any]:
    logger.info(f"Starting indexing for identifier={identifier}, component={component_name}")
    
    # Create identifier path
    identifier_path = get_user_scoped_identifier_path(
        identifier=identifier,
        base_path=get_settings().github_identifier_path,
        owner_identifier=owner_identifier,
    )
    component_dir = identifier_path / "sources" / component_name
    db_path = identifier_path / "chroma_db"

    # Early exit: if the component has no C/C++ source files, return immediately.
    # Without this guard, ChromaDB's global fallback (Pass 2) would return the
    # nearest match from an *unrelated* component, producing wrong results.
    valid_cpp_extensions = (".cpp", ".c", ".hpp", ".h", ".cc", ".cxx")
    has_source_files = component_dir.exists() and any(
        f.lower().endswith(valid_cpp_extensions)
        for _, _, _files in os.walk(str(component_dir))
        for f in _files
    )
    if not has_source_files:
        logger.info(
            "Component '%s' has no C/C++ source files in %s; skipping ChromaDB query to prevent cross-component fallback",
            component_name, component_dir,
        )
        return {
            "status": "no_source",
            "message": f"No C/C++ source files available for {component_name}; source code retrieval skipped",
            "component_name": component_name,
            "source_file": source_file,
            "function_name": function_name,
        }

    config = PortalConfig.from_settings()
    provider = config.github_embeddings_provider
    logger.info(f"Using embedding provider '{provider}' for component sourcecode retrieval")

    if provider == "ollama":
        logger.info("Using Ollama for GitHub code embeddings")
        model_name = config.github_open_embeddings_model
        embedding_url = config.github_open_embeddings_url

        handler = IndexingHandler(
            db_path=db_path,
            provider_name="ollama",
            model_name=model_name,
            embedded_url=embedding_url,
            api_key=None,
            deployment_id=None,
            api_version=None
        )

    elif provider == "azure-deployment":
        logger.info("Using Azure deployment for GitHub code embeddings")
        model_name = config.github_azure_embeddings_model
        embedding_url = config.github_azure_embeddings_url
        api_key = config.azure_embeddings_api_key
        deployment_id = config.github_azure_embeddings_deployment_id
        api_version = config.github_azure_embeddings_model_api_version

        handler = IndexingHandler(
            db_path=db_path,
            provider_name="azure-deployment",
            model_name=model_name,
            embedded_url=embedding_url,
            api_key=api_key,
            deployment_id=deployment_id,
            api_version=api_version
        )
    else:
        logger.error(f"Invalid embedding provider configured: {provider}")
        return {
            "status": "failed",
            "message": f"indexing of {component_name} for identifier {identifier} is failed due to invalid embedding provider configuration",
            "component_name": component_name,
        }

    component_commit_signature = ""
    component_is_indexed = False
    if component_dir.exists():
        component_commit_signature = handler.handler_get_component_commit_signature(str(component_dir))
        component_is_indexed = handler.handler_is_component_commit_indexed(
            component_name=component_name,
            commit_signature=component_commit_signature,
            embedding_fingerprint=handler.embedding_fingerprint,
        )

    # Bootstrap index on-demand if this identifier does not have vectors yet.
    try:
        collection_count = handler.collection.count()
    except Exception as count_exc:
        logger.warning("Unable to read ChromaDB collection count before query: %s", count_exc)
        collection_count = -1

    if collection_count == 0:
        if component_dir.exists():
            logger.info("Collection is empty, indexing component '%s' from %s before query", component_name, component_dir)
            if handler.handler_seed_database(str(component_dir)):
                if not component_commit_signature:
                    component_commit_signature = handler.handler_get_component_commit_signature(str(component_dir))
                handler.handler_mark_component_commit_indexed(
                    component_name=component_name,
                    component_path=str(component_dir),
                    commit_signature=component_commit_signature,
                    embedding_fingerprint=handler.embedding_fingerprint,
                )
                component_is_indexed = True
        else:
            logger.warning("Component source directory does not exist for indexing: %s", component_dir)

    doc_list, meta_list = handler.handler_query_database(source_file, function_name, line_no)

    # Retry index only when commit+embedding cache state is stale.
    if (doc_list is None or meta_list is None) and component_dir.exists() and not component_is_indexed:
        logger.info(
            "No query hits for '%s' in '%s'. Commit+embedding cache is stale for component '%s'; reindexing and retrying once.",
            function_name,
            source_file,
            component_name,
        )
        if handler.handler_seed_database(str(component_dir)):
            if not component_commit_signature:
                component_commit_signature = handler.handler_get_component_commit_signature(str(component_dir))
            handler.handler_mark_component_commit_indexed(
                component_name=component_name,
                component_path=str(component_dir),
                commit_signature=component_commit_signature,
                embedding_fingerprint=handler.embedding_fingerprint,
            )
            doc_list, meta_list = handler.handler_query_database(source_file, function_name, line_no)
    elif (doc_list is None or meta_list is None) and component_dir.exists() and component_is_indexed:
        logger.info(
            "No query hits for '%s' in '%s', but component '%s' is already indexed for commit %s and embedding %s; skipping redundant reindex.",
            function_name,
            source_file,
            component_name,
            component_commit_signature,
            handler.embedding_fingerprint,
        )

    if doc_list is None or meta_list is None:
        logger.warning(f"No results found in ChromaDB for function {function_name} in file {source_file}")
        return {
            "status": "failed",
            "message": f"Failed to retrieve source code for {function_name} in {source_file}",
            "component_name": component_name,
        }
    logger.info(f"Query returned {len(doc_list)} documents and {len(meta_list)} metadata entries for function {function_name} in file {source_file}")
    sourcecode = "\n".join(doc_list) if doc_list else ""

    logger.info(f"Successfully retrieved source code for {function_name} in {source_file} sourcecode length: {len(sourcecode)} characters")
    return {
        "status": "success",
        "message": f"Successfully retrieved source code for {function_name} in {source_file}",
        "component_name": component_name,
        "source_file": source_file,
        "function_name": function_name,
        "sourcecode": sourcecode
    }



def portal_downloader_indexing_sourcecode(
    identifier: str,
    components: List[str],
    owner_identifier: str,
    force_reindex: bool = False,
    progress_callback: Optional[Callable[[str, str, int], None]] = None) -> Dict[str, Any]:
    
    logger.info(f"Starting indexing for identifier={identifier}, components={components}, owner_identifier={owner_identifier}")
    
    # Create identifier path
    identifier_path = get_user_scoped_identifier_path(
        identifier=identifier,
        base_path=get_settings().github_identifier_path,
        owner_identifier=owner_identifier,
    )

    if components is None or len(components) == 0:
        logger.error("No components specified for indexing")
        return {
            "status": "failed",
            "message": "No components specified for indexing",
            "component_name": None,
        }

    normalized_components = [component.strip() for component in components if component and component.strip()]
    if len(normalized_components) == 0:
        logger.error("No valid components specified for indexing after normalization")
        return {
            "status": "failed",
            "message": "No valid components specified for indexing",
            "component_name": None,
        }

    primary_component_name = normalized_components[0]

    db_path = identifier_path / "chroma_db"

    config = PortalConfig.from_settings()
    provider = config.github_embeddings_provider
    logger.info(f"Using embedding provider '{provider}' for component sourcecode indexing")

    model_name = ""
    embedding_url = ""
    if provider == "ollama":
        logger.info("Using Ollama for GitHub code embeddings")
        model_name = config.github_open_embeddings_model
        embedding_url = config.github_open_embeddings_url

        is_ready, backend_error = check_embedding_backend_ready(
            provider=provider,
            embedding_url=embedding_url,
            model_name=model_name,
            timeout_seconds=config.github_embeddings_preflight_timeout_seconds,
        )
        if not is_ready:
            logger.error("Skipping repository traversal because embedding backend is not ready: %s", backend_error)
            downloader_emit("error", backend_error, 50, progress_callback)
            return {
                "status": "failed",
                "message": backend_error,
                "component_name": primary_component_name,
            }

        handler = IndexingHandler(
            db_path=db_path,
            provider_name="ollama",
            model_name=model_name,
            embedded_url=embedding_url,
            api_key=None,
            deployment_id=None,
            api_version=None
        )

    elif provider == "azure-deployment":
        logger.info("Using Azure deployment for GitHub code embeddings")
        model_name = config.github_azure_embeddings_model
        embedding_url = config.github_azure_embeddings_url
        api_key = config.azure_embeddings_api_key
        deployment_id = config.github_azure_embeddings_deployment_id
        api_version = config.github_azure_embeddings_model_api_version

        logger.info(
            "Checking Azure embedding preflight inputs api_version=%s, embedding_url=%s, deployment_id=%s, model_name=%s, api_key_set=%s",
            api_version,
            embedding_url,
            deployment_id,
            model_name,
            bool(api_key),
        )

        is_ready, backend_error = check_embedding_backend_ready(
            provider=provider,
            embedding_url=embedding_url,
            model_name=model_name,
            api_key=api_key,
            deployment_id=deployment_id,
            api_version=api_version,
            timeout_seconds=config.github_embeddings_preflight_timeout_seconds,
        )
        if not is_ready:
            logger.error("Skipping repository traversal because embedding backend is not ready: %s", backend_error)
            downloader_emit("error", backend_error, 50, progress_callback)
            return {
                "status": "failed",
                "message": backend_error,
                "component_name": primary_component_name,
            }

        handler = IndexingHandler(
            db_path=db_path,
            provider_name="azure-deployment",
            model_name=model_name,
            embedded_url=embedding_url,
            api_key=api_key,
            deployment_id=deployment_id,
            api_version=api_version
        )
    else:
        logger.error(f"Invalid embedding provider configured: {provider}")
        return {
            "status": "failed",
            "message": f"indexing of {primary_component_name} for identifier {identifier} is failed due to invalid embedding provider configuration",
            "component_name": primary_component_name,
        }

    total_components = len(normalized_components)
    success_count = 0
    component_results: List[Dict[str, Any]] = []

    for index, component_name in enumerate(normalized_components):
        component_dir = identifier_path / "sources" / component_name
        base_progress = 50 + int((index / total_components) * 45)

        downloader_emit(
            "indexing",
            f"Indexing component {component_name} ({index + 1}/{total_components}) using {provider} embeddings",
            base_progress,
            progress_callback,
        )

        if not component_dir.exists():
            logger.error("Indexing skipped because component directory does not exist: %s", component_dir)
            component_results.append(
                {
                    "component_name": component_name,
                    "status": "failed",
                    "message": f"Source code directory does not exist for component {component_name}",
                }
            )
            continue

        commit_signature = handler.handler_get_component_commit_signature(str(component_dir))
        if not force_reindex and handler.handler_is_component_commit_indexed(
            component_name,
            commit_signature,
            embedding_fingerprint=handler.embedding_fingerprint,
        ):
            success_count += 1
            logger.info(
                "Skipping indexing for component %s because commit signature and embedding fingerprint are already indexed: %s / %s",
                component_name,
                commit_signature,
                handler.embedding_fingerprint,
            )
            component_results.append(
                {
                    "component_name": component_name,
                    "status": "success",
                    "message": f"indexing of {component_name} skipped (already indexed for same commit signature and embedding configuration)",
                    "commit_signature": commit_signature,
                    "embedding_fingerprint": handler.embedding_fingerprint,
                }
            )
            continue

        component_progress_start = 50 + int((index / total_components) * 45)
        component_progress_end = 50 + int(((index + 1) / total_components) * 45)
        component_progress_end = max(component_progress_start + 1, component_progress_end)

        # Resolve targeted files from impacted_components.json when available.
        # The file lives alongside the minidump dumps for this identifier.
        impacted_json_path = (
            get_user_scoped_identifier_path(
                identifier=identifier,
                base_path=get_settings().dashboard_incidents_path,
                owner_identifier=owner_identifier,
            )
            / "minidumps"
            / "dumps"
            / "impacted_components.json"
        )
        target_files: Optional[set[str]] = None
        if impacted_json_path.is_file():
            resolved = extract_target_files_from_impacted_components(
                json_path=str(impacted_json_path),
                component_name=component_name,
                component_dir=str(component_dir),
            )
            if resolved:
                target_files = resolved
                logger.info(
                    "Targeted indexing: %d file(s) from impacted_components.json for component %s",
                    len(target_files), component_name,
                )
            else:
                logger.info(
                    "No matching files in impacted_components.json for component %s; falling back to full-repo indexing",
                    component_name,
                )
        else:
            logger.debug(
                "impacted_components.json not found at %s; using full-repo indexing",
                impacted_json_path,
            )

        result = handler.handler_seed_database(
            str(component_dir),
            progress_callback=progress_callback,
            progress_start=component_progress_start,
            progress_end=component_progress_end,
            target_files=target_files,
        )
        if result:
            success_count += 1
            handler.handler_mark_component_commit_indexed(
                component_name=component_name,
                component_path=str(component_dir),
                commit_signature=commit_signature,
                embedding_fingerprint=handler.embedding_fingerprint,
            )
            logger.info("Indexing completed successfully for component %s at %s", component_name, component_dir)
            component_results.append(
                {
                    "component_name": component_name,
                    "status": "success",
                    "message": f"indexing of {component_name} for identifier {identifier} is success",
                    "commit_signature": commit_signature,
                }
            )
        else:
            logger.error("Indexing failed for component %s at %s", component_name, component_dir)
            component_results.append(
                {
                    "component_name": component_name,
                    "status": "failed",
                    "message": f"indexing of {component_name} for identifier {identifier} is failed",
                    "commit_signature": commit_signature,
                }
            )

    overall_status = "success" if success_count == total_components else "failed"
    failed_components = [item for item in component_results if item.get("status") != "success"]
    summary_message = f"indexed {success_count}/{total_components} components for identifier {identifier}"
    if failed_components:
        failed_names = ", ".join(str(item.get("component_name", "unknown")) for item in failed_components)
        first_failure_reason = str(failed_components[0].get("message", "unknown reason"))
        summary_message = (
            f"{summary_message}; failed_components={failed_names}; first_failure_reason={first_failure_reason}"
        )

    downloader_emit("indexing_complete", f"Indexing completed: {summary_message}", 100, progress_callback)
    return {
        "status": overall_status,
        "message": summary_message,
        "component_name": primary_component_name,
        "component_results": component_results,
    }



@dataclass
class PortalConfig:
    # Configuration for Portal API access
    identifier_path: str
    github_token_rdkcentral: str
    github_token_rdke: str
    github_download_path: str
    rdke_repos_access_token: str
    rdkcentral_repos_access_token: str

    # Configuration for GitHub code indexing
    github_embeddings_provider: str
    github_embeddings_preflight_timeout_seconds: float

    # open LLM embedding model configuration
    github_open_embeddings_url: str
    github_open_embeddings_model: str

    # azure embedding model configuration
    github_azure_embeddings_url: str
    azure_embeddings_api_key: str 
    github_azure_embeddings_deployment_id: str
    github_azure_embeddings_model: str 
    github_azure_embeddings_model_api_version: str

    @classmethod
    def from_settings(cls) -> "PortalConfig":
        settings = get_settings()
        return cls(
            identifier_path=str(settings.github_identifier_path).rstrip("/"),
            github_token_rdkcentral=settings.github_token_rdkcentral,
            github_token_rdke=settings.github_token_rdke,
            github_download_path=settings.github_download_path,
            rdke_repos_access_token=settings.rdke_repos_access_token,
            rdkcentral_repos_access_token=settings.rdkcentral_repos_access_token,

            github_embeddings_provider=settings.github_embeddings_provider,
            github_embeddings_preflight_timeout_seconds=settings.github_embeddings_preflight_timeout_seconds,

            github_open_embeddings_url=settings.github_open_embeddings_url,
            github_open_embeddings_model=settings.github_open_embeddings_model,
            
            github_azure_embeddings_url=settings.github_azure_embeddings_url,
            azure_embeddings_api_key=settings.azure_embeddings_api_key,
            github_azure_embeddings_deployment_id=settings.github_azure_embeddings_deployment_id,
            github_azure_embeddings_model=settings.github_azure_embeddings_model,
            github_azure_embeddings_model_api_version=settings.github_azure_embeddings_model_api_version,
        )

    def validate(self) -> None:
        if not self.identifier_path:
            raise ValueError("GITHUB_IDENTIFIER_PATH is required")
        if not self.github_token_rdkcentral:
            raise ValueError("GITHUB_TOKEN_RDKCENTRAL is required")
        if not self.github_token_rdke:
            raise ValueError("GITHUB_TOKEN_RDKE is required")
        if not self.github_download_path:
            raise ValueError("GITHUB_DOWNLOAD_PATH is required")
        if not self.rdke_repos_access_token:
            raise ValueError("RDKE_REPOS_ACCESS_TOKEN is required")
        if not self.rdkcentral_repos_access_token:
            raise ValueError("RDKCENTRAL_REPOS_ACCESS_TOKEN is required")
        if self.github_embeddings_provider not in ("ollama", "azure-deployment"):
            raise ValueError("GITHUB_EMBEDDING_PROVIDER must be either 'ollama' or 'azure-deployment'")
        if self.github_embeddings_preflight_timeout_seconds <= 0:
            raise ValueError("GITHUB_EMBEDDINGS_PREFLIGHT_TIMEOUT_SECONDS must be greater than 0")
        if self.github_embeddings_provider == "ollama":
            if not self.github_open_embeddings_url:
                raise ValueError("GITHUB_OPEN_EMBEDDINGS_API_URL is required for Ollama embedding provider")
            if not self.github_open_embeddings_model:
                raise ValueError("GITHUB_OPEN_EMBEDDING_MODEL is required for Ollama embedding provider")
        elif self.github_embeddings_provider == "azure-deployment":
            if not self.github_azure_embeddings_url:
                raise ValueError("GITHUB_AZURE_EMBEDDINGS_API_URL is required for Azure embedding provider")
            if not self.azure_embeddings_api_key:
                raise ValueError("AZURE_EMBEDDINGS_API_KEY is required for Azure embedding provider")
            if not self.github_azure_embeddings_deployment_id:
                raise ValueError("GITHUB_AZURE_EMBEDDING_DEPLOYMENT_ID is required for Azure embedding provider")
            if not self.github_azure_embeddings_model:
                raise ValueError("GITHUB_AZURE_EMBEDDINGS_MODEL is required for Azure embedding provider")
            if not self.github_azure_embeddings_model_api_version:
                raise ValueError("GITHUB_AZURE_EMBEDDINGS_MODEL_API_VERSION is required for Azure embedding provider")
