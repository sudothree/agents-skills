# CWE-74: Improper Neutralization of Special Elements in Output Used by a Downstream Component ('Injection')

Source: [CWE-74](https://cwe.mitre.org/data/definitions/74.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: ASVS not mapped
Coverage: Coverage only

## What fails

The product builds output for another component, such as a query, a shell command, a template, or a document, from externally influenced input without removing or quoting the special elements that component treats as syntax. The downstream parser reads part of the data as structure or as an instruction.

This is the parent class of the specific injections in this category. Classify here only when the finding is genuinely injection into an interpreter and no more specific CWE in `## CWE coverage` describes the interpreter.

## When to classify a finding here

- A value is joined into a string that a database, shell, template engine, LDAP directory, XML parser, or log consumer later parses.
- The same construction is vulnerable across several interpreters, so the finding is described at the neutralization boundary rather than one interpreter.

## Evidence to cite

- The construction site and the interpreter that consumes the result, at `file:line`.
- The input source that reaches the construction.

## Fix

- Separate data from syntax at the boundary. Use the interpreter's parameter, argument, or variable interface instead of string assembly.
- When separation is impossible, escape with that interpreter's own syntax and keep the dynamic part minimal.
- Name the specific interpreter in the finding and use the matching rule group: SQL or NoSQL, OS command, HTML output, template or expression language, or LDAP.
