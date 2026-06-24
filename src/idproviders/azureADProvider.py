import os
import jwt
from jwt import PyJWKClient
from typing import Dict, Any

class SecureAzureADProvider:
    def __init__(self):
        # These are loaded securely from your cloud provider's secret manager or environment
        self.tenant_id = os.environ.get("AZURE_TENANT_ID")
        self.client_id = os.environ.get("AZURE_CLIENT_ID")
        
        if not self.tenant_id or not self.client_id:
            raise RuntimeError("Azure AD Configuration missing on the remote server.")

        # 1. Point to Microsoft's dynamic public key endpoint for your tenant
        jwks_url = f"https://login.microsoftonline.com/{self.tenant_id}/discovery/v2.0/keys"
        
        # 2. PyJWKClient securely fetches and caches Microsoft's rotating public keys
        self.jwks_client = PyJWKClient(jwks_url)

    def authenticate_sso(self, sso_token: str) -> Dict[str, Any]:
        """Cryptographically validates the Azure AD token and returns the payload."""
        try:
            # Dynamically select the correct public key matching the token's header (kid)
            signing_key = self.jwks_client.get_signing_key_from_jwt(sso_token)

            # Securely decode and validate the token
            # This automatically checks the cryptographic signature and expiration time
            payload = jwt.decode(
                sso_token,
                signing_key.key,
                algorithms=["RS256"],
                audience=self.client_id, # Ensures the token was generated FOR this specific app
                issuer=f"https://login.microsoftonline.com/{self.tenant_id}/v2.0" # Ensures your tenant issued it
            )
            
            return {"is_valid": True, "payload": payload}

        except jwt.ExpiredSignatureError:
            return {"is_valid": False, "error": "The SSO token has expired."}
        except jwt.InvalidTokenError as e:
            return {"is_valid": False, "error": f"Invalid token: {str(e)}"}
        except Exception as e:
            return {"is_valid": False, "error": "An unexpected authentication error occurred."}

    def get_user_profile(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """
        Extracts user profile data directly from the validated OIDC token claims.
        If the token lacks data, you would make an authenticated call to MS Graph API here.
        """
        # A standard Azure AD ID token contains basic user details in its claims
        return {
            "name": payload.get("name", "Unknown Name"),
            "email": payload.get("preferred_username", payload.get("upn", "Unknown Email")),
            "object_id": payload.get("oid"),
            "tenant_id": payload.get("tid"),
            # For deeper data like team/org, you extract custom claims configured in Azure AD
            # Or use the token to query https://graph.microsoft.com/v1.0/me
            "roles": payload.get("roles", []) 
        }