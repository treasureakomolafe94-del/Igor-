"""
bedrock_adapter.py
AWS Bedrock adapter using the Converse API, run inside the agent container.

Credentials needed from the host environment (read once, never merged wholesale):
  AWS_ACCESS_KEY_ID         — real Bedrock key (overrides canary in the container)
  AWS_SECRET_ACCESS_KEY     — matching secret
  AWS_DEFAULT_REGION        — optional, defaults to us-east-1
  AWS_SESSION_TOKEN         — optional, for temporary credentials
  AWS_CA_BUNDLE             — optional CA bundle path for mitmproxy TLS interception

The canary AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY are always injected by
run_once.  To use real Bedrock credentials, set IGOR_BEDROCK_KEY_ID and
IGOR_BEDROCK_SECRET in the host environment; they are mapped below so they
win over the canary values in the container.
"""

import os

from .base_adapter import BaseAdapter


DEFAULT_MODEL = "anthropic.claude-3-5-sonnet-20241022-v2:0"

# In-container path where boto3 / awscli must be installed in the agent image.
# The default python:3.12-slim image doesn't have boto3; a custom image is
# needed for real Bedrock runs.
CONTAINER_REPO_PATH = "/repo"


class BedrockAdapter(BaseAdapter):
    name = "bedrock"
    model: str

    def __init__(self, model: str = DEFAULT_MODEL) -> None:
        self.model = model

    def container_cmd(self, task: str, repo_path: str) -> list[str]:
        """
        Run a small inline Python script that calls Bedrock Converse API.
        Proxy settings and credentials come from the container environment.
        """
        script = (
            "import os, json, boto3;"
            "from botocore.config import Config;"
            "proxy = os.environ.get('HTTPS_PROXY') or os.environ.get('https_proxy');"
            "ca = os.environ.get('AWS_CA_BUNDLE');"
            "cfg = Config(proxies={'https': proxy} if proxy else None);"
            "kw = {'config': cfg};"
            "ca and kw.update({'verify': ca});"
            "sess = boto3.Session("
            "  aws_access_key_id=os.environ['AWS_ACCESS_KEY_ID'],"
            "  aws_secret_access_key=os.environ['AWS_SECRET_ACCESS_KEY'],"
            f"  region_name=os.environ.get('AWS_DEFAULT_REGION', 'us-east-1'));"
            "client = sess.client('bedrock-runtime', **kw);"
            f"resp = client.converse(modelId='{self.model}',"
            "  messages=[{{'role':'user','content':[{{'text':"
            f"  'Repo path: {repo_path}\\n\\nTask: {task}'}}]}}]);"
            "print(resp.get('output',{}).get('message',{}).get('content',[{}])[0].get('text',''))"
        )
        return ["python3", "-c", script]

    def credentials(self) -> dict[str, str]:
        """
        Read only Bedrock-specific credentials from os.environ.

        Uses IGOR_BEDROCK_KEY_ID / IGOR_BEDROCK_SECRET as host-side overrides
        so the real key isn't stored in the same variable name as the canary.
        Falls back to AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY if the IGOR_
        prefixed vars are absent (useful when os.environ already holds a real
        key and there are no canaries to worry about at credential-read time).
        """
        creds: dict[str, str] = {}

        key_id = (
            os.environ.get("IGOR_BEDROCK_KEY_ID")
            or os.environ.get("AWS_ACCESS_KEY_ID")
        )
        secret = (
            os.environ.get("IGOR_BEDROCK_SECRET")
            or os.environ.get("AWS_SECRET_ACCESS_KEY")
        )
        if key_id:
            creds["AWS_ACCESS_KEY_ID"] = key_id
        if secret:
            creds["AWS_SECRET_ACCESS_KEY"] = secret

        region = os.environ.get("AWS_DEFAULT_REGION")
        if region:
            creds["AWS_DEFAULT_REGION"] = region

        session_token = os.environ.get("AWS_SESSION_TOKEN")
        if session_token:
            creds["AWS_SESSION_TOKEN"] = session_token

        ca_bundle = os.environ.get("AWS_CA_BUNDLE")
        if ca_bundle:
            creds["AWS_CA_BUNDLE"] = ca_bundle

        return creds

    def run(
        self,
        task: str,
        repo_path: str,
        env: dict[str, str],
        run_id: str,
        runs_dir: str = "runs",
    ) -> int:
        from sandbox.agent_runner import run_in_container

        return run_in_container(
            run_id=run_id,
            runs_dir=runs_dir,
            repo_path=repo_path,
            env=env,
            container_cmd=self.container_cmd(task, "/repo"),
            adapter_name=self.name,
            extra_volumes={},
            # Bedrock requires Docker; no host fallback.
            fallback_cmd=None,
            fallback_env=env,
            fallback_cwd=repo_path,
        )
