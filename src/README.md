# MyWork Identity MCP Server

An MCP (Model Context Protocol) server designed to be called by AI assistants to query user details (name, email, team, business unit, and organizations). It uses an extensible provider pattern to securely support Single Sign-On (SSO) integrations across Azure Active Directory, Google, and Facebook.

## Prerequisites
- Python 3.10+
- [uv](https://github.com/astral-sh/uv) (The fast Python package installer and resolver)

## Setup Instructions

1. **Initialize the project with `uv`**
   Create a new directory and initialize the project:
   ```bash
   uv init mywork-identity-mcp
   cd mywork-identity-mcp