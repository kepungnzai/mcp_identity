import os
from typing import Dict, Any
from abc import ABC, abstractmethod
from mcp.server.fastmcp import FastMCP
from idproviders import SecureAzureADProvider

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("mywork-identity")
azure_provider = SecureAzureADProvider()

@mcp.tool()
def identify_user(sso_token: str) -> Dict[str, Any]:
    """
    Identify the current user's enterprise profile using their SSO token.
    
    Args:
        sso_token: A valid Azure AD OIDC ID Token or Access Token.
    """
    # 1. Validate the token cryptographically
    auth_result = azure_provider.authenticate_sso(sso_token)
    
    if not auth_result["is_valid"]:
        return {"error": auth_result["error"]}
        
    # 2. Extract and return the profile safely based ONLY on the validated token payload
    validated_payload = auth_result["payload"]
    return azure_provider.get_user_profile(validated_payload)

if __name__ == "__main__":
    # Running remotely via streamable-http or SSE
    mcp.run(transport="streamable-http")