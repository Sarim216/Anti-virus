import re
import math
from typing import List


class SuspiciousWPDetector:
    def split_in_chunks(self, text: str, chunk_size: int) -> List[str]:
        """
        Split the given text into chunks of the specified size.
        If the last chunk is smaller than 10 characters, it is merged with the previous chunk.
        """
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        if not isinstance(chunk_size, int) or chunk_size <= 0:
            raise ValueError("chunk_size must be a positive integer")

        chunks: List[str] = []
        for i in range(0, len(text), chunk_size):
            # Use slicing which is safe and does not raise exceptions
            chunks.append(text[i:i + chunk_size])

        # Merge the last tiny chunk with the previous one if needed
        if len(chunks) > 1 and len(chunks[-1]) < 10:
            # Use explicit concatenation via join to avoid accidental in‑place mutation
            merged = "".join([chunks[-2], chunks[-1]])
            chunks[-2] = merged
            chunks.pop(-1)

        return chunks

    def unique_chars_per_chunk_percentage(self, text: str, chunk_size: int) -> float:
        """
        Calculate the average percentage of unique characters per chunk.
        """
        chunks = self.split_in_chunks(text, chunk_size)
        if not chunks:
            return 0.0

        unique_chars_percentages: List[float] = []
        for chunk in chunks:
            total = len(chunk)
            if total == 0:
                continue
            unique = len(set(chunk))
            unique_chars_percentages.append(unique / total)

        if not unique_chars_percentages:
            return 0.0

        return sum(unique_chars_percentages) / len(unique_chars_percentages) * 100

    def vowels_percentage(self, text: str) -> float:
        """
        Return the percentage of vowel characters in the text.
        """
        if not isinstance(text, str):
            raise TypeError("text must be a string")

        vowels = 0
        total = 0
        for c in text:
            if not c.isalpha():
                continue
            total += 1
            if c.lower() in "aeiou":
                vowels += 1

        return (vowels / total * 100) if total else 0.0

    def word_to_char_ratio(self, text: str) -> float:
        """
        Compute the ratio of words to characters, expressed as a percentage.
        """
        if not isinstance(text, str):
            raise TypeError("text must be a string")

        chars = len(text)
        if chars == 0:
            return 0.0

        words = len([x for x in re.split(r"[\W_]+", text) if x.strip()])
        return words / chars * 100

    def deviation_score(self, percentage: float, lower_bound: float, upper_bound: float) -> float:
        """
        Calculate a deviation score based on how far a percentage lies outside the given bounds.
        """
        if not (0 <= lower_bound < upper_bound <= 100):
            raise ValueError("Bounds must be within 0‑100 and lower_bound < upper_bound")

        if percentage < lower_bound:
            # Guard against math domain errors by ensuring the argument is > 0
            delta = max(lower_bound - percentage, 1e-12)
            return math.log(delta, lower_bound) * 100
        elif percentage > upper_bound:
            delta = max(percentage - upper_bound, 1e-12)
            return math.log(delta, 100 - upper_bound) * 100
        else:
            return 0.0

    def classify(self, text: str):
        """
        Classify the given text as Safe, Unknown, Suspicious, or Malware.
        """
        if not text:
            return 0.0

        ucpcp = self.unique_chars_per_chunk_percentage(text, 10)
        vp = self.vowels_percentage(text)
        wtcr = self.word_to_char_ratio(text)

        ucpcp_dev = max(self.deviation_score(ucpcp, 45, 50), 1)
        vp_dev = max(self.deviation_score(vp, 35, 45), 1)
        wtcr_dev = max(self.deviation_score(wtcr, 15, 20), 1)

        # All deviation values are guaranteed to be >= 1, so log10 is safe
        combined_log = (math.log10(ucpcp_dev) + math.log10(vp_dev) + math.log10(wtcr_dev)) / 6
        score = math.floor(max(combined_log * 100, 1))

        if 75 <= score < 80:
            return "Unknown"
        elif 80 <= score < 90:
            return "Suspicious"
        elif score >= 90:
            return "Malware"
        else:
            return "Safe"