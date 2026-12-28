# WebProfile: Product Requirements (PRD)
Version 0.1, 23 December 2026

## Problem
Site owners often do not know what their website reveals: server software, frameworks, missing protections and old archived pages.

## Users
A student, or the person who looks after a college or small firm website.

## Goal
Give a hostname you are allowed to check. Get a short, plain report: what is visible, how risky, how to fix.

## Version 1 features
1. Scope record before any check
2. Status code and response headers
3. Technology hints with evidence and confidence
4. Missing security headers
5. Wayback Machine history summary
6. JSON and Markdown report

## Out of scope
Port scanning, login attempts, form submission, crawling, exploitation, web screen, database.

## Success
One command produces both reports for an authorized site. Nothing runs without a scope record. Every finding shows source and time.

## Risks
Wrong technology guess; misuse on other people's sites; incomplete archive data.
