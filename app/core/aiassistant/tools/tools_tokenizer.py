"""
LLM token counter tool for ClearTicket AI assistant.

"""

from pathlib import Path
from typing import Union

import tiktoken
from tokenizers import Tokenizer

import logging
logger = logging.getLogger(__name__)

llama = "Llama 3.1 8B"
gemma3 = "Gemma 3 27B"
claude = "Claude Sonnet 4.6"
claude_encoding = "cl100k_base"
gpt5nano = "GPT-5.4-nano"
gpt5nano_encoding = "o200k_base"

# Path to the Llama 3.1 8B BPE tokenizer file, stored statically in app/datastore/tokenizer/
LLAMA_TOKENIZER_PATH = Path(__file__).parents[3] / "datastore" / "tokenizer" / "llama3.1_8b_tokenizer.json"
GEMMA3_TOKENIZER_PATH = Path(__file__).parents[3] / "datastore" / "tokenizer" / "gemma3_27b_tokenizer.json"


class llmTokenizer:
    """
    Token counter for supported LLM models.

    Args:
        modelName: One of ``llama``, ``gemma3``, or ``claude``.

    Raises:
        ValueError: If an unsupported model name is given.
        FileNotFoundError: If the Llama or Gemma tokenizer.json cannot be located.
    """

    def __init__(self, modelName: str) -> None:
        self.modelName = modelName
        self.tokenizer: Union[Tokenizer, tiktoken.Encoding]

        if modelName == llama:
            if not LLAMA_TOKENIZER_PATH.exists():
                raise FileNotFoundError(
                    f"Llama tokenizer file not found at '{LLAMA_TOKENIZER_PATH}'."
                )
            self.tokenizer = Tokenizer.from_file(str(LLAMA_TOKENIZER_PATH))
            logger.info("llmTokenizer: loaded Llama tokenizer from %s", LLAMA_TOKENIZER_PATH)

        elif modelName == gemma3:
            if not GEMMA3_TOKENIZER_PATH.exists():
                raise FileNotFoundError(
                    f"Gemma3 tokenizer file not found at '{GEMMA3_TOKENIZER_PATH}'."
                )
            self.tokenizer = Tokenizer.from_file(str(GEMMA3_TOKENIZER_PATH))
            logger.info("llmTokenizer: loaded Gemma3 tokenizer from %s", GEMMA3_TOKENIZER_PATH)

        elif modelName == claude:
            self.tokenizer = tiktoken.get_encoding(claude_encoding)
            logger.info("llmTokenizer: loaded Claude tokenizer (%s)", claude_encoding)

        elif modelName == gpt5nano:
            try:
                self.tokenizer = tiktoken.encoding_for_model("gpt-5.4-nano")
                logger.info("llmTokenizer: loaded GPT-5.4-nano tokenizer via encoding_for_model")
            except KeyError:
                self.tokenizer = tiktoken.get_encoding(gpt5nano_encoding)
                logger.info("llmTokenizer: gpt-5.4-nano not in registry, fell back to %s", gpt5nano_encoding)

        else:
            raise ValueError(
                f"Unsupported model: '{modelName}'. "
                f"Supported models: '{llama}', '{gemma3}', '{claude}', '{gpt5nano}'."
            )

    def countTokensFromString(self, text: str) -> int:
        """
        Count tokens in a raw string without reading from a file.

        Args:
            text: The text to tokenize.

        Returns:
            Number of tokens produced by the model's tokenizer.
        """
        encoded = self.tokenizer.encode(text)
        numTokens = len(encoded) if isinstance(encoded, list) else len(encoded.ids)

        logger.debug(
            "llmTokenizer.countTokensFromString: model=%s tokens=%d chars=%d",
            self.modelName, numTokens, len(text),
        )
        return numTokens

    def countTokens(self, fileName: str, filePath: Path) -> dict:
        """
        Count tokens and characters in a text file.

        Args:
            fileName: Name of the file to read (filename only, no directory).
            filePath: Directory ``Path`` that contains ``fileName``.

        Returns:
            dict with keys:
                ``numTokens``    – number of tokens produced by the model's tokenizer
                ``numCharacters`` – total character count of the file

        Raises:
            FileNotFoundError: If the file does not exist.
        """
        fullPath = Path(filePath) / fileName
        try:
            text = fullPath.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise FileNotFoundError(f"File not found: '{fullPath}'")

        numTokens = self.countTokensFromString(text)

        logger.debug(
            "llmTokenizer.countTokens: model=%s file=%s tokens=%d chars=%d",
            self.modelName, fullPath, numTokens, len(text),
        )
        return {
            "numTokens": numTokens,
            "numCharacters": len(text),
        }
