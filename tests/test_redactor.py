import unittest

from secret_guard.redactor import redact_text


class RedactorTests(unittest.TestCase):
    def test_redacts_regex_and_entropy_matches(self) -> None:
        key = "sk-fake1234567890abcdefghij"
        token = "Ab3dEf5gHi7jKl9mNp2qRs4tUv6wX8y"
        text = f"key={key}\ntoken: {token}\n"

        redacted = redact_text(text)

        self.assertEqual(
            redacted,
            "key=[REDACTED:OPENAI_STYLE_KEY]\n"
            "token: [REDACTED:HIGH_ENTROPY_TOKEN]\n",
        )

    def test_allowlisted_line_is_unchanged(self) -> None:
        text = "sk-fake1234567890abcdefghij EXAMPLE_KEY\n"

        self.assertEqual(redact_text(text), text)


if __name__ == "__main__":
    unittest.main()