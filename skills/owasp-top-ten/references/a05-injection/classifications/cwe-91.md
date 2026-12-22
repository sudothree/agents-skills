# CWE-91: XML Injection (aka Blind XPath Injection)

Source: [CWE-91](https://cwe.mitre.org/data/definitions/91.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: ASVS not mapped
Coverage: Coverage only

## What fails

Input is inserted into an XML document or an XPath expression without escaping, so the input adds elements, attributes, or comments, or changes which nodes an XPath selection returns. In the blind form the attacker sees no document and infers the result from application behaviour.

## When to classify a finding here

- Request input is concatenated into an XML document that is then parsed, signed, stored, or sent downstream.
- Request input is inserted into an XPath expression used for lookup or authorization decisions.

## Evidence to cite

- The XML construction or XPath use and the input, at `file:line`.
- The parser or evaluator that consumes the result.

## Fix

- Build XML with a DOM or an encoder that escapes text and attribute values, and validate the document against a schema.
- Use XPath variables or a precompiled expression instead of concatenating values into the expression.
