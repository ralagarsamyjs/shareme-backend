import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from app.core.aiassistant.tools.tools_tokenizer import llmTokenizer, llama, claude, gemma3, gpt5nano

SAMPLE_TEXT = (
    "The quick brown fox jumps over the lazy dog. "
    "Tokenization splits text into sub-word units called tokens. "
    "Llama 3.1 uses BPE with a 128,256-token vocabulary."
)


class TestLlamaTokenizer(unittest.TestCase):

    def setUp(self):
        self.tokenizer = llmTokenizer(llama)

    def test_returns_dict_with_expected_keys(self):
        with TemporaryDirectory() as tmpDir:
            tmpFile = Path(tmpDir) / "sample.txt"
            tmpFile.write_text(SAMPLE_TEXT, encoding="utf-8")

            result = self.tokenizer.countTokens(tmpFile.name, Path(tmpDir))
            print(f"\n  [{llama}] result={result}")

            self.assertIn("numTokens", result)
            self.assertIn("numCharacters", result)

    def test_token_count_is_positive(self):
        with TemporaryDirectory() as tmpDir:
            tmpFile = Path(tmpDir) / "sample.txt"
            tmpFile.write_text(SAMPLE_TEXT, encoding="utf-8")

            result = self.tokenizer.countTokens(tmpFile.name, Path(tmpDir))
            print(f"\n  [{llama}] numTokens={result['numTokens']}")

            self.assertGreater(result["numTokens"], 0)

    def test_character_count_matches_text_length(self):
        with TemporaryDirectory() as tmpDir:
            tmpFile = Path(tmpDir) / "sample.txt"
            tmpFile.write_text(SAMPLE_TEXT, encoding="utf-8")

            result = self.tokenizer.countTokens(tmpFile.name, Path(tmpDir))
            print(f"\n  [{llama}] numCharacters={result['numCharacters']}")

            self.assertEqual(result["numCharacters"], len(SAMPLE_TEXT))

    def test_file_not_found_raises(self):
        with self.assertRaises(FileNotFoundError):
            self.tokenizer.countTokens("nonexistent.txt", Path("/tmp"))


class TestClaudeTokenizer(unittest.TestCase):

    def setUp(self):
        self.tokenizer = llmTokenizer(claude)

    def test_returns_dict_with_expected_keys(self):
        with TemporaryDirectory() as tmpDir:
            tmpFile = Path(tmpDir) / "sample.txt"
            tmpFile.write_text(SAMPLE_TEXT, encoding="utf-8")

            result = self.tokenizer.countTokens(tmpFile.name, Path(tmpDir))
            print(f"\n  [{claude}] result={result}")

            self.assertIn("numTokens", result)
            self.assertIn("numCharacters", result)

    def test_token_count_is_positive(self):
        with TemporaryDirectory() as tmpDir:
            tmpFile = Path(tmpDir) / "sample.txt"
            tmpFile.write_text(SAMPLE_TEXT, encoding="utf-8")

            result = self.tokenizer.countTokens(tmpFile.name, Path(tmpDir))
            print(f"\n  [{claude}] numTokens={result['numTokens']}")

            self.assertGreater(result["numTokens"], 0)

    def test_character_count_matches_text_length(self):
        with TemporaryDirectory() as tmpDir:
            tmpFile = Path(tmpDir) / "sample.txt"
            tmpFile.write_text(SAMPLE_TEXT, encoding="utf-8")

            result = self.tokenizer.countTokens(tmpFile.name, Path(tmpDir))
            print(f"\n  [{claude}] numCharacters={result['numCharacters']}")

            self.assertEqual(result["numCharacters"], len(SAMPLE_TEXT))

    def test_file_not_found_raises(self):
        with self.assertRaises(FileNotFoundError):
            self.tokenizer.countTokens("nonexistent.txt", Path("/tmp"))


class TestGemma3Tokenizer(unittest.TestCase):

    def setUp(self):
        self.tokenizer = llmTokenizer(gemma3)

    def test_returns_dict_with_expected_keys(self):
        with TemporaryDirectory() as tmpDir:
            tmpFile = Path(tmpDir) / "sample.txt"
            tmpFile.write_text(SAMPLE_TEXT, encoding="utf-8")

            result = self.tokenizer.countTokens(tmpFile.name, Path(tmpDir))
            print(f"\n  [{gemma3}] result={result}")

            self.assertIn("numTokens", result)
            self.assertIn("numCharacters", result)

    def test_token_count_is_positive(self):
        with TemporaryDirectory() as tmpDir:
            tmpFile = Path(tmpDir) / "sample.txt"
            tmpFile.write_text(SAMPLE_TEXT, encoding="utf-8")

            result = self.tokenizer.countTokens(tmpFile.name, Path(tmpDir))
            print(f"\n  [{gemma3}] numTokens={result['numTokens']}")

            self.assertGreater(result["numTokens"], 0)

    def test_character_count_matches_text_length(self):
        with TemporaryDirectory() as tmpDir:
            tmpFile = Path(tmpDir) / "sample.txt"
            tmpFile.write_text(SAMPLE_TEXT, encoding="utf-8")

            result = self.tokenizer.countTokens(tmpFile.name, Path(tmpDir))
            print(f"\n  [{gemma3}] numCharacters={result['numCharacters']}")

            self.assertEqual(result["numCharacters"], len(SAMPLE_TEXT))

    def test_file_not_found_raises(self):
        with self.assertRaises(FileNotFoundError):
            self.tokenizer.countTokens("nonexistent.txt", Path("/tmp"))


class TestGPT5NanoTokenizer(unittest.TestCase):

    def setUp(self):
        self.tokenizer = llmTokenizer(gpt5nano)

    def test_returns_dict_with_expected_keys(self):
        with TemporaryDirectory() as tmpDir:
            tmpFile = Path(tmpDir) / "sample.txt"
            tmpFile.write_text(SAMPLE_TEXT, encoding="utf-8")

            result = self.tokenizer.countTokens(tmpFile.name, Path(tmpDir))
            print(f"\n  [{gpt5nano}] result={result}")

            self.assertIn("numTokens", result)
            self.assertIn("numCharacters", result)

    def test_token_count_is_positive(self):
        with TemporaryDirectory() as tmpDir:
            tmpFile = Path(tmpDir) / "sample.txt"
            tmpFile.write_text(SAMPLE_TEXT, encoding="utf-8")

            result = self.tokenizer.countTokens(tmpFile.name, Path(tmpDir))
            print(f"\n  [{gpt5nano}] numTokens={result['numTokens']}")

            self.assertGreater(result["numTokens"], 0)

    def test_character_count_matches_text_length(self):
        with TemporaryDirectory() as tmpDir:
            tmpFile = Path(tmpDir) / "sample.txt"
            tmpFile.write_text(SAMPLE_TEXT, encoding="utf-8")

            result = self.tokenizer.countTokens(tmpFile.name, Path(tmpDir))
            print(f"\n  [{gpt5nano}] numCharacters={result['numCharacters']}")

            self.assertEqual(result["numCharacters"], len(SAMPLE_TEXT))

    def test_uses_o200k_base_encoding(self):
        """GPT-5.4-nano must resolve to the o200k_base encoding."""
        import tiktoken
        expected = tiktoken.get_encoding("o200k_base")
        sample = "Hello world"
        self.assertEqual(
            self.tokenizer.tokenizer.encode(sample),
            expected.encode(sample),
        )

    def test_file_not_found_raises(self):
        with self.assertRaises(FileNotFoundError):
            self.tokenizer.countTokens("nonexistent.txt", Path("/tmp"))


class TestUnsupportedModel(unittest.TestCase):

    def test_unsupported_model_raises_value_error(self):
        with self.assertRaises(ValueError):
            llmTokenizer("GPT-4")


if __name__ == "__main__":
    unittest.main(verbosity=2)
