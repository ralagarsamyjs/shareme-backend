import os, json
from pathlib import Path
import re
import hashlib
import shutil
import subprocess
import time
from datetime import datetime, timezone
from urllib.parse import urlparse
import chromadb
import requests
from chromadb.utils import embedding_functions
from tree_sitter import Language, Parser, Query, QueryCursor
import tree_sitter_cpp
from typing import cast, Any, Callable
from chromadb.api.types import EmbeddingFunction, Embeddable, Metadata
from chromadb.api.shared_system_client import SharedSystemClient


import logging
logger = logging.getLogger(__name__)


DEBUG_SRC_PREFIX = "/usr/src/debug/"


def extract_target_files_from_impacted_components(
    json_path: str,
    component_name: str,
    component_dir: str,
) -> set[str]:
    """Parse impacted_components.json and return absolute on-disk paths for the
    given component that exist inside component_dir.

    Yocto debug paths follow the pattern::

        /usr/src/debug/<pkg>/<version>/(git/|<pkg-version>/)<relative_path>

    The version segment and the 'git' / package-version sub-directory are
    stripped so the remainder can be joined with component_dir to locate the
    actual downloaded source file on disk.

    Example
    -------
    ``/usr/src/debug/aamp/3.3.6e-r0/git/middleware/drm/ocdm/foo.cpp``
    → ``{component_dir}/middleware/drm/ocdm/foo.cpp``

    Returns an empty set when the JSON is missing, the component has no
    entries, or none of the entries resolve to existing files (in which case
    the caller should fall back to full-repo indexing).
    """
    target: set[str] = set()

    try:
        with open(json_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:
        logger.warning("Failed to load impacted_components.json from %s: %s", json_path, exc)
        return target

    components = data.get("components", {})
    if not isinstance(components, dict):
        logger.warning("impacted_components.json has unexpected structure in %s", json_path)
        return target

    entries = components.get(component_name, [])
    if not entries:
        logger.info(
            "No entries for component '%s' in %s; will fall back to full-repo indexing",
            component_name, json_path,
        )
        return target

    component_root = Path(component_dir)
    for entry in entries:
        raw_path = entry.get("file", "")
        if not raw_path:
            continue

        # Resolve any '..' segments (e.g. build/../gstreamer-1.18.5/)
        normalized = os.path.normpath(raw_path)
        if not normalized.startswith(DEBUG_SRC_PREFIX):
            logger.debug("Skipping non-debug path: %s", raw_path)
            continue

        relative = normalized[len(DEBUG_SRC_PREFIX):]
        parts = relative.split("/")

        # Expected layout: [pkg, version, (git | pkg-version-dir), ...rest]
        if len(parts) < 3:
            logger.debug("Debug path too short to parse: %s", raw_path)
            continue

        # parts[0] = package name  (skip)
        # parts[1] = version string (skip)
        # parts[2] = 'git'  OR  a renamed source dir like 'gstreamer-1.18.5'
        rest_idx = 2
        seg = parts[rest_idx]
        if seg == "git" or re.match(r"^[A-Za-z][A-Za-z0-9_.-]*-\d", seg):
            rest_idx = 3

        relative_file = "/".join(parts[rest_idx:])
        if not relative_file:
            continue

        abs_path = str(component_root / relative_file)
        if os.path.isfile(abs_path):
            target.add(abs_path)
        else:
            logger.debug(
                "Impacted file not on disk (may not be downloaded yet): %s → %s",
                raw_path, abs_path,
            )

    logger.info(
        "Resolved %d/%d impacted file(s) on disk for component '%s'",
        len(target), len(entries), component_name,
    )
    return target


# chat model example:
# OLLAMA_URL = "http://10.211.55.2:11434/api/chat"
# LLM_MODEL = "gemma3:4b"

# ollama example:
# model_name = "mxbai-embed-large"
# embedded_url = http://10.211.55.2:11434/api/embeddings

# Azure deployment example:
# embedded_url = "https://your-azure-endpoint.openai.azure.com/"
# model_name = "text-embedding-3-small"  # Base model name for Azure

class IndexingHandler:

    @staticmethod
    def is_schema_error(exc: Exception) -> bool:
        error_str = str(exc).lower()
        return "no such table" in error_str or "no such column" in error_str

    def wipe_and_reset_db(self) -> None:
        """Delete the stale ChromaDB directory and recreate it so that
        chromadb==1.5.9 can initialize a fresh schema from scratch."""
        logger.warning(
            "ChromaDB schema at %s is incompatible with chromadb==1.5.9. "
            "Deleting stale database directory and reinitializing.",
            self.db_path,
        )
        shutil.rmtree(self.db_path, ignore_errors=True)
        self.db_path.mkdir(parents=True, exist_ok=True)

    def clear_chroma_system_cache(self) -> None:
        """Best-effort reset of Chroma's in-process system cache.

        PersistentClient may reuse cached systems keyed by path, which can keep
        stale sqlite handles alive even after directory deletion.
        """
        try:
            clear_method = getattr(SharedSystemClient, "clear_system_cache", None)
            if callable(clear_method):
                clear_method()
        except Exception as exc:
            logger.debug("Unable to clear Chroma system cache: %s", exc)

    def init_chroma_client(self):
        """Open (or create) the PersistentClient.  If the on-disk database
        is missing the ``tenants`` table (migration #4 from chromadb<0.4),
        wipe the directory and reinitialize so the correct 1.5.9 schema is
        written from scratch."""
        try:
            return chromadb.PersistentClient(path=str(self.db_path))
        except Exception as exc:
            if self.is_schema_error(exc):
                self.wipe_and_reset_db()
                self.clear_chroma_system_cache()
                return chromadb.PersistentClient(path=str(self.db_path))
            raise

    def get_or_create_collection(
        self,
        name: str,
        embedding_function: Any,
        metadata: dict,
    ):
        """Call get_or_create_collection and recover from schema errors.

        ``PersistentClient.__init__`` can succeed even against a database
        that was created before migration #4 (tenants table), because the
        error only surfaces when the collection is actually queried.
        If that happens, wipe the database, recreate the client, and retry.
        """
        max_attempts = 3
        for attempt in range(1, max_attempts + 1):
            try:
                return self.chroma_client.get_or_create_collection(
                    name=name,
                    embedding_function=cast(EmbeddingFunction[Embeddable], embedding_function),
                    metadata=metadata,
                )
            except Exception as exc:
                if not self.is_schema_error(exc) or attempt >= max_attempts:
                    raise

                logger.warning(
                    "ChromaDB schema error during get_or_create_collection attempt %s/%s (%s). "
                    "Wiping stale database and retrying.",
                    attempt,
                    max_attempts,
                    exc,
                )
                self.wipe_and_reset_db()
                self.clear_chroma_system_cache()
                self.chroma_client = self.init_chroma_client()

        raise RuntimeError("Failed to initialize ChromaDB collection after schema recovery retries")

    def handler_build_db_scope(self, provider_name: str, model_name: str, embedding_fingerprint: str) -> str:
        raw_scope = f"{provider_name}_{model_name}"
        normalized_scope = re.sub(r"[^a-zA-Z0-9._-]+", "-", raw_scope).strip("-._")
        if not normalized_scope:
            normalized_scope = provider_name
        return f"{normalized_scope}_{embedding_fingerprint[:12]}"

    def __init__(self,
                 db_path: Path, 
                 provider_name: str, 
                 model_name: str, 
                 embedded_url: str,
                 deployment_id: str | None = None, 
                 api_version: str | None = None, 
                 api_key: str | None = None):
        
        # Initialize Tree-sitter C++ Parser
        self.cpp_language = Language(tree_sitter_cpp.language())
        self.parser = Parser(self.cpp_language)

        # Initialize Local ChromaDB & Code-Specific Embedding Model
        db_root_path = Path(db_path)
        db_root_path.mkdir(parents=True, exist_ok=True)
        normalized_provider = (provider_name or "").strip().lower()
        if normalized_provider not in ("ollama", "azure-deployment"):
            raise ValueError(f"Unsupported embedding provider '{provider_name}'. Expected one of: ollama, azure-deployment")
        
        embedded_url = embedded_url.strip().strip('"').strip("'").rstrip("/")
        parsed_url = urlparse(embedded_url)
        safe_embedded_endpoint = parsed_url.netloc or parsed_url.path or "unknown-endpoint"

        normalized_model_name = (model_name or "").strip()
        if not normalized_model_name:
            raise ValueError("Embedding model_name is required")

        normalized_deployment_id = (deployment_id or "").strip()
        normalized_api_version = (api_version or "").strip()
        has_api_key = bool((api_key or "").strip())

        if normalized_provider == "azure-deployment":
            if not normalized_deployment_id:
                raise ValueError("Azure embedding deployment_id is required when provider_name='azure-deployment'")
            if not normalized_api_version:
                raise ValueError("Azure embedding api_version is required when provider_name='azure-deployment'")
            if not has_api_key:
                raise ValueError("Azure embedding api_key is required when provider_name='azure-deployment'")

        embedding_identity_raw = "|".join([
            normalized_provider,
            normalized_model_name,
            normalized_deployment_id,
            normalized_api_version,
            embedded_url,
        ])
        self.embedding_fingerprint = hashlib.sha1(embedding_identity_raw.encode("utf-8")).hexdigest()
        self.db_scope = self.handler_build_db_scope(
            provider_name=normalized_provider,
            model_name=normalized_model_name,
            embedding_fingerprint=self.embedding_fingerprint,
        )
        self.db_path = db_root_path / self.db_scope
        self.db_path.mkdir(parents=True, exist_ok=True)
        self.component_index_state_file = self.db_path / "component_index_state.json"
        self.chroma_client = self.init_chroma_client()
        self.collection_name = f"cpp_local_source_{normalized_provider}_{self.embedding_fingerprint[:12]}"
        self.upsert_batch_size = 64
        self.upsert_max_retries = 3
        self.upsert_retry_backoff_seconds = 1.0
        self.progress_emit_every_files = 10
        self.progress_emit_interval_seconds = 10.0
        self.azure_embedding_timeout_seconds = 60.0
        self.azure_embedding_max_retries = 2

        logger.info(
            "Initialized ChromaDB client root=%s scoped_path=%s provider=%s model=%s endpoint=%s collection=%s",
            db_root_path,
            self.db_path,
            normalized_provider,
            normalized_model_name,
            safe_embedded_endpoint,
            self.collection_name,
        )

        if normalized_provider == "ollama":
            # 2. Use OllamaEmbeddingFunction
            ollama_emb_fn = embedding_functions.OllamaEmbeddingFunction(
                url=embedded_url,
                model_name=normalized_model_name
            )

            # 3. Create or fetch the collection bound to your Ollama model
            self.collection = self.get_or_create_collection(
                name=self.collection_name,
                embedding_function=ollama_emb_fn,
                metadata={
                    "description": "Embeddings of C/C++ source code functions for local retrieval",
                    "provider": normalized_provider,
                    "model_name": normalized_model_name,
                    "deployment_id": normalized_deployment_id,
                    "api_version": normalized_api_version,
                    "embedding_fingerprint": self.embedding_fingerprint,
                },
            )
        elif normalized_provider == "azure-deployment":
            # 2. Use OpenAIEmbeddingFunction but pass Azure-specific parameters
            azure_emb_fn = embedding_functions.OpenAIEmbeddingFunction(
                api_key=api_key,
                api_base=embedded_url,
                api_type="azure",
                api_version=normalized_api_version,
                deployment_id=normalized_deployment_id,
                model_name=normalized_model_name,
            )

            # Chroma's built-in wrapper does not expose request timeout.
            # Override the underlying client to avoid default 600s stalls.
            from openai import AzureOpenAI

            azure_emb_fn.client = AzureOpenAI(
                api_key=api_key,
                api_version=normalized_api_version,
                azure_endpoint=embedded_url,
                azure_deployment=normalized_deployment_id,
                timeout=self.azure_embedding_timeout_seconds,
                max_retries=self.azure_embedding_max_retries,
            )

            logger.info(
                "Configured Azure embedding client timeout=%.1fs max_retries=%s",
                self.azure_embedding_timeout_seconds,
                self.azure_embedding_max_retries,
            )

            # 3. Create or fetch the collection bound to your Azure model
            self.collection = self.get_or_create_collection(
                name=self.collection_name,
                embedding_function=azure_emb_fn,
                metadata={
                    "description": "Embeddings of C/C++ source code functions for local retrieval",
                    "provider": normalized_provider,
                    "model_name": normalized_model_name,
                    "deployment_id": normalized_deployment_id,
                    "api_version": normalized_api_version,
                    "embedding_fingerprint": self.embedding_fingerprint,
                },
            )


    def handler_upsert_batch(self, documents: list[str], metadatas: list[Metadata], ids: list[str], context_label: str) -> None:
        for attempt_number in range(1, self.upsert_max_retries + 1):
            try:
                self.collection.upsert(
                    documents=documents,
                    metadatas=metadatas,
                    ids=ids,
                )
                return
            except Exception as exc:
                if attempt_number >= self.upsert_max_retries:
                    raise

                backoff_seconds = self.upsert_retry_backoff_seconds * (2 ** (attempt_number - 1))
                logger.warning(
                    "Batch upsert retry %s/%s failed for %s (batch_size=%s): %s. Retrying in %.2fs",
                    attempt_number,
                    self.upsert_max_retries,
                    context_label,
                    len(ids),
                    exc,
                    backoff_seconds,
                )
                time.sleep(backoff_seconds)


    def handler_emit_indexing_progress(
        self,
        progress_callback: Callable[[str, str, int], None] | None,
        processed_cpp_files: int,
        total_cpp_files: int,
        indexed_functions: int,
        progress_start: int,
        progress_end: int,
    ) -> None:
        if progress_callback is None or total_cpp_files <= 0:
            return

        bounded_start = max(0, min(100, progress_start))
        bounded_end = max(bounded_start, min(100, progress_end))
        file_ratio = min(1.0, max(0.0, processed_cpp_files / total_cpp_files))
        progress_value = bounded_start + int((bounded_end - bounded_start) * file_ratio)

        progress_callback(
            "indexing_files",
            f"Indexed {indexed_functions} functions across {processed_cpp_files}/{total_cpp_files} C/C++ files",
            progress_value,
        )


    def handler_load_component_index_state(self) -> dict[str, Any]:
        if not self.component_index_state_file.exists():
            return {}

        try:
            with open(self.component_index_state_file, "r", encoding="utf-8") as state_file:
                state_data = json.load(state_file)
            return state_data if isinstance(state_data, dict) else {}
        except Exception as exc:
            logger.warning("Failed to read component index state from %s: %s", self.component_index_state_file, exc)
            return {}


    def handler_save_component_index_state(self, state_data: dict[str, Any]) -> None:
        try:
            with open(self.component_index_state_file, "w", encoding="utf-8") as state_file:
                json.dump(state_data, state_file, indent=2, sort_keys=True)
        except Exception as exc:
            logger.warning("Failed to persist component index state to %s: %s", self.component_index_state_file, exc)


    def handler_get_component_commit_signature(self, component_path: str) -> str:
        component_root = Path(component_path)
        git_roots: list[Path] = []

        if (component_root / ".git").exists():
            git_roots.append(component_root)

        for child in sorted(component_root.iterdir()) if component_root.exists() else []:
            if child.is_dir() and (child / ".git").exists():
                git_roots.append(child)

        if len(git_roots) == 0:
            return "no-git-signature"

        commit_entries: list[str] = []
        for git_root in sorted(git_roots):
            git_result = subprocess.run(
                ["git", "-C", str(git_root), "rev-parse", "HEAD"],
                check=False,
                capture_output=True,
                text=True,
            )
            if git_result.returncode != 0:
                relative_root = str(git_root.relative_to(component_root)) if git_root != component_root else "."
                commit_entries.append(f"{relative_root}:unresolved")
                continue

            relative_root = str(git_root.relative_to(component_root)) if git_root != component_root else "."
            commit_hash = (git_result.stdout or "").strip()
            commit_entries.append(f"{relative_root}:{commit_hash}")

        signature_raw = "|".join(sorted(commit_entries))
        signature_hash = hashlib.sha1(signature_raw.encode("utf-8")).hexdigest()
        return signature_hash


    def handler_is_component_commit_indexed(self, component_name: str, commit_signature: str, embedding_fingerprint: str | None = None) -> bool:
        state_data = self.handler_load_component_index_state()
        component_state = state_data.get(component_name)
        if not isinstance(component_state, dict):
            return False

        if component_state.get("commit_signature") != commit_signature:
            return False

        if embedding_fingerprint:
            return component_state.get("embedding_fingerprint") == embedding_fingerprint

        return True


    def handler_mark_component_commit_indexed(self, component_name: str, component_path: str, commit_signature: str, embedding_fingerprint: str | None = None) -> None:
        state_data = self.handler_load_component_index_state()
        state_data[component_name] = {
            "commit_signature": commit_signature,
            "component_path": component_path,
            "indexed_at": datetime.now(timezone.utc).isoformat(),
            "embedding_fingerprint": embedding_fingerprint or self.embedding_fingerprint,
        }
        self.handler_save_component_index_state(state_data)


    def handler_extract_cpp_functions(self, file_path):
        """Extracts function source code blocks safely using modern py-tree-sitter APIs."""
        with open(file_path, "rb") as f:
            source_code = f.read()
            
        tree = self.parser.parse(source_code)
        functions = []
        
        # 1. Provide the Language instance explicitly as the first argument
        query_string = "(function_definition) @function"
        query = Query(self.cpp_language, query_string)
        
        # 2. Instantiate QueryCursor by passing the compiled query inside it
        query_cursor = QueryCursor(query)
        
        # 3. Trigger captures using only the root node target framework
        captures = query_cursor.captures(tree.root_node)
        
        # 4. Process the new dictionary format: {"capture_name": [Node, Node, ...]}
        if "function" in captures:
            matched_nodes = captures["function"]
            
            for node in matched_nodes:
                # Safely read slice offsets out of the Node instances
                start_byte = node.start_byte
                end_byte = node.end_byte
                
                func_bytes = source_code[start_byte:end_byte]
                func_string = func_bytes.decode("utf-8", errors="ignore")
                
                # Extract start line tuple row data safely
                start_line = node.start_point[0] + 1
                
                functions.append({
                    "code": func_string,
                    "start_line": start_line
                })
                
        return functions


    def handler_seed_database(
        self,
        repo_path: str,
        progress_callback: Callable[[str, str, int], None] | None = None,
        progress_start: int = 50,
        progress_end: int = 95,
        target_files: set[str] | None = None,
    ) -> bool:
        """Scans and pushes your C/C++ codebase into ChromaDB.

        Parameters
        ----------
        target_files:
            Optional set of absolute file paths to index.  When supplied only
            those files are processed and all other source files in the repo
            tree are skipped.  Pass ``None`` (default) to index the full repo.
        """
        if target_files is not None:
            logger.info(
                "Targeted indexing mode: %d file(s) to index from %s",
                len(target_files), repo_path,
            )
            logger.info(20*"=")
            logger.info("Target files:\n%s", "\n".join(sorted(target_files)))
            logger.info(20*"=")

        else:
            logger.info("Full-repo indexing mode at path: %s", repo_path)
        doc_id = 0
        indexed_functions = 0
        scanned_cpp_files = 0
        processed_cpp_files = 0
        empty_extract_files = 0
        file_error_count = 0
        valid_extensions = (".cpp", ".c", ".hpp", ".h", ".cc", ".cxx")
        last_progress_emit_time = time.monotonic()

        # Build the list of files to process.
        # When target_files is provided we iterate directly — no directory walk needed.
        if target_files is not None:
            files_to_process = sorted(target_files)
        else:
            files_to_process = []
            for root, _, files in os.walk(repo_path):
                for file in files:
                    if file.lower().endswith(valid_extensions):
                        files_to_process.append(os.path.join(root, file))

        total_cpp_files = len(files_to_process)

        #skip indexing if no valid files to process
        if total_cpp_files == 0:
            logger.info("No valid C/C++ files found to process in %s, skipping indexing", repo_path)
            return True

        for file_path in files_to_process:
            logger.info(f"Processing file: {file_path}")
            if target_files is None and not file_path.lower().endswith(valid_extensions):
                continue
            #checking if the component root exists on disk before processing the file
            fp_parts = Path(file_path).parts
            src_idx = next((i for i, p in enumerate(fp_parts) if p == "sources"), None)
            if src_idx is not None and src_idx + 1 < len(fp_parts):
                component_root = Path(*fp_parts[: src_idx + 2])
                if not component_root.is_dir():
                    logger.info("Skipping %s: component root %s does not exist on disk", file_path, component_root)
                    continue
            scanned_cpp_files += 1
            processed_cpp_files += 1
            file_name = os.path.basename(file_path)

            try:
                funcs = self.handler_extract_cpp_functions(file_path)
                if not funcs:
                    empty_extract_files += 1
                    logger.debug("No function_definition captures found in %s", file_path)

                batch_documents: list[str] = []
                batch_metadatas: list[Metadata] = []
                batch_ids: list[str] = []

                for func in funcs:
                    unique_key = f"{file_path}:{func['start_line']}"
                    unique_hash = hashlib.sha1(unique_key.encode("utf-8")).hexdigest()
                    batch_documents.append(func["code"])
                    batch_metadatas.append({
                        "file_path": file_path,
                        "file_name": file_name,
                        "start_line": func["start_line"]
                    })
                    batch_ids.append(f"src_{unique_hash}")

                    if len(batch_ids) >= self.upsert_batch_size:
                        self.handler_upsert_batch(
                            documents=batch_documents,
                            metadatas=batch_metadatas,
                            ids=batch_ids,
                            context_label=file_path,
                        )
                        upserted_count = len(batch_ids)
                        doc_id += upserted_count
                        indexed_functions += upserted_count
                        batch_documents.clear()
                        batch_metadatas.clear()
                        batch_ids.clear()

                if len(batch_ids) > 0:
                    self.handler_upsert_batch(
                        documents=batch_documents,
                        metadatas=batch_metadatas,
                        ids=batch_ids,
                        context_label=file_path,
                    )
                    upserted_count = len(batch_ids)
                    doc_id += upserted_count
                    indexed_functions += upserted_count
            except Exception as e:
                logger.error(f"Error processing file {file_path}: {e}")
                file_error_count += 1

            current_time = time.monotonic()
            should_emit_periodic = (processed_cpp_files % self.progress_emit_every_files == 0)
            should_emit_elapsed = (current_time - last_progress_emit_time) >= self.progress_emit_interval_seconds
            should_emit_last = processed_cpp_files >= total_cpp_files
            if should_emit_periodic or should_emit_elapsed or should_emit_last:
                self.handler_emit_indexing_progress(
                    progress_callback=progress_callback,
                    processed_cpp_files=processed_cpp_files,
                    total_cpp_files=total_cpp_files,
                    indexed_functions=indexed_functions,
                    progress_start=progress_start,
                    progress_end=progress_end,
                )
                last_progress_emit_time = current_time
  
        logger.info(
            "Index summary: cached=%s, scanned_cpp_files=%s, files_with_zero_functions=%s, file_errors=%s",
            indexed_functions,
            scanned_cpp_files,
            empty_extract_files,
            file_error_count,
        )
        logger.info(f"Successfully cached {doc_id} functions locally.")

        if indexed_functions == 0:
            if file_error_count > 0:
                logger.error(
                    "Indexing failed for path %s because no functions were cached (file_errors=%s)",
                    repo_path,
                    file_error_count,
                )
                return False
            logger.info(
                "No indexable functions found in %s (file_errors=0); skipping indexing gracefully",
                repo_path,
            )
            return True

        if file_error_count > 0:
            logger.warning(
                "Indexing completed with partial file errors for path %s (cached=%s, file_errors=%s)",
                repo_path,
                indexed_functions,
                file_error_count,
            )

        return True


    def strip_cpp_template_args(self, text: str) -> str:
        """Remove nested C++ template argument blocks, preserving outer tokens."""
        output_chars: list[str] = []
        depth = 0
        for ch in text:
            if ch == "<":
                depth += 1
                continue
            if ch == ">":
                if depth > 0:
                    depth -= 1
                    continue
            if depth == 0:
                output_chars.append(ch)
        return "".join(output_chars)


    def normalize_cpp_function_query_terms(self, signature: str) -> list[str]:
        """Build stable query terms from very complex C++ signatures."""
        if not signature:
            return []

        compact_signature = re.sub(r"\s+", " ", signature).strip()
        without_args = compact_signature.split("(", 1)[0].strip()
        without_templates = self.strip_cpp_template_args(without_args)

        terms: list[str] = []

        # Prefer leaf after scope resolution, handling return types in front.
        if "::" in without_templates:
            scope_leaf = without_templates.split("::")[-1].strip()
            if " " in scope_leaf:
                scope_leaf = scope_leaf.split()[-1]
            scope_leaf = scope_leaf.strip("*&")
            if scope_leaf:
                terms.append(scope_leaf)

        # Fallback to last valid identifier token in the normalized signature.
        identifiers = re.findall(r"~?[A-Za-z_][A-Za-z0-9_]*", without_templates)
        if identifiers:
            terms.append(identifiers[-1])

        # Keep a broader fallback for semantic embedding search.
        if without_templates:
            terms.append(without_templates)
        if compact_signature:
            terms.append(compact_signature)

        # Deduplicate while preserving order and remove trivial/empty tokens.
        unique_terms: list[str] = []
        seen: set[str] = set()
        for term in terms:
            cleaned = term.strip()
            if not cleaned or cleaned in seen or len(cleaned) < 2:
                continue
            seen.add(cleaned)
            unique_terms.append(cleaned)
        return unique_terms


    def extract_query_docs_and_metadata(self, results: Any) -> tuple[list[str], list[dict]] | tuple[None, None]:
        if not results:
            return None, None

        docs = results.get("documents")
        metas = results.get("metadatas")
        if not docs or not metas or len(docs) == 0 or len(metas) == 0:
            return None, None

        doc_bucket = docs[0]
        meta_bucket = metas[0]
        if not doc_bucket or not meta_bucket:
            return None, None

        doc_list = [str(doc) for doc in doc_bucket] if isinstance(doc_bucket, list) else [str(doc_bucket)]
        meta_list = [dict(meta) if not isinstance(meta, dict) else meta for meta in meta_bucket] if isinstance(meta_bucket, list) else [dict(meta_bucket) if not isinstance(meta_bucket, dict) else meta_bucket]

        if not doc_list or not meta_list:
            return None, None
        return doc_list, meta_list


    def sort_results_by_line_distance(self, doc_list: list[str], meta_list: list[dict], line_no: str) -> tuple[list[str], list[dict]]:
        """Prefer matches nearest to the requested line when metadata has start_line."""
        try:
            target_line = int(line_no)
        except (TypeError, ValueError):
            return doc_list, meta_list

        paired = list(zip(doc_list, meta_list))

        def distance_key(item: tuple[str, dict]) -> tuple[int, int]:
            _, metadata = item
            start_line = metadata.get("start_line")
            if start_line is None:
                return (1, 10**9)
            try:
                start_line_int = int(start_line)
                return (0, abs(start_line_int - target_line))
            except (TypeError, ValueError):
                return (1, 10**9)

        paired.sort(key=distance_key)
        sorted_docs = [doc for doc, _ in paired]
        sorted_meta = [meta for _, meta in paired]
        return sorted_docs, sorted_meta


    def log_collection_miss_diagnostics(self, source_file: str, query_terms: list[str]) -> None:
        file_name = os.path.basename(source_file)
        diagnostics: dict[str, Any] = {
            "collection_count": None,
            "file_name": file_name,
            "file_match_count": None,
            "probe": {},
        }

        try:
            diagnostics["collection_count"] = self.collection.count()
        except Exception as exc:
            diagnostics["collection_count"] = f"error: {exc}"

        try:
            file_rows = self.collection.get(
                where={"file_name": file_name},
                include=["metadatas"],
                limit=10,
            )
            file_ids = file_rows.get("ids", []) if file_rows else []
            diagnostics["file_match_count"] = len(file_ids)
        except Exception as exc:
            diagnostics["file_match_count"] = f"error: {exc}"

        probe_limit = min(2, len(query_terms))
        for term in query_terms[:probe_limit]:
            try:
                probe_result = self.collection.query(
                    query_texts=[term],
                    n_results=3,
                )
                ids = probe_result.get("ids", []) if probe_result else []
                distances = probe_result.get("distances", []) if probe_result else []
                diagnostics["probe"][term] = {
                    "ids": ids,
                    "distances": distances,
                }
            except Exception as exc:
                diagnostics["probe"][term] = {"error": str(exc)}

        logger.warning("ChromaDB miss diagnostics: %s", diagnostics)


    def handler_query_database(self, source_file: str, function_name: str, line_no:str) -> tuple[list[str], list[dict]] | tuple[None, None]:

        logger.info(f"Searching ChromaDB for Function: '{function_name}' inside File: '{source_file}'")

        full_function_signature = function_name
        absolute_file_path = source_file
        
        if not absolute_file_path or absolute_file_path == "":
            return None, None
        
        file_name = os.path.basename(absolute_file_path)
        query_terms = self.normalize_cpp_function_query_terms(full_function_signature)

        logger.info("Normalized query terms for '%s': %s", function_name, query_terms)

        # Pass 1: strict file-name filter for precision.
        for query_term in query_terms:
            results = self.collection.query(
                query_texts=[query_term],
                where={"file_name": file_name},
                n_results=5,
            )
            logger.info("ChromaDB strict query term='%s' results: %s", query_term, results)

            doc_list, meta_list = self.extract_query_docs_and_metadata(results)
            if doc_list and meta_list:
                return self.sort_results_by_line_distance(doc_list, meta_list, line_no)

        # Pass 2: fallback without file filter, useful when source_file points outside indexed repo.
        for query_term in query_terms:
            results = self.collection.query(
                query_texts=[query_term],
                n_results=5,
            )
            logger.info("ChromaDB fallback query term='%s' results: %s", query_term, results)

            doc_list, meta_list = self.extract_query_docs_and_metadata(results)
            if doc_list and meta_list:
                return self.sort_results_by_line_distance(doc_list, meta_list, line_no)

        logger.warning(
            "No ChromaDB hits for function='%s', file='%s', normalized_terms=%s",
            function_name,
            source_file,
            query_terms,
        )
        self.log_collection_miss_diagnostics(source_file=source_file, query_terms=query_terms)

        return None, None

