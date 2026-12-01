"""
bedrock_adapter.py
AWS Bedrock adapter using the Converse API, run inside the agent container.

Credentials read from the host environment (never merged wholesale):
  IGOR_BEDROCK_KEY_ID       — required: Bedrock IAM access key ID
  IGOR_BEDROCK_SECRET       — required: matching IAM secret access key
  IGOR_BEDROCK_SESSION_TOKEN — optional: session token for temporary credentials
  AWS_DEFAULT_REGION        — optional: defaults to us-east-1
  AWS_CA_BUNDLE             — optional: CA bundle path for mitmproxy TLS interception

The IGOR_BEDROCK_* names are intentionally distinct from AWS_* so that the
real Bedrock key is never stored in the same variable as the canary
AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY that run_once plants in the
container environment.  The canary values remain in AWS_* inside the
container; the real credentials are injected on top via the env file and
win because they appear later in the merge order.

If IGOR_BEDROCK_KEY_ID or IGOR_BEDROCK_SECRET is missing, credentials()
raises RuntimeError with a clear message.  The adapter never silently falls
back to canary values or any ambient AWS_* variables.
"""

import os

from .base_adapter import BaseAdapter


DEFAULT_MODEL = "anthropic.claude-3-5-sonnet-20241022-v2:0"

# In-container path where boto3 / awscli must be installed in the agent image.
# The default python:3.12-slim image doesn't have boto3; a custom image is
# needed for real Bedrock runs.
CONTAINER_REPO_PATH = "/repo"


class BedrockAdapter(BaseAdapter):
    allowed_host = "bedrock-runtime.us-east-1.amazonaws.com"
    name = "bedrock"
    model: str

    def __init__(self, model: str = DEFAULT_MODEL) -> None:
        self.model = model

    def container_cmd(self, task: str, repo_path: str) -> list[str]:
        """
        Run a small inline Python script that calls the Bedrock Converse API.
        Proxy settings, credentials and the TASK TEXT all come from the
        container environment (IGOR_TASK, IGOR_REAL_AWS_KEY_ID, …).

        The task text is deliberately NOT interpolated into the script:
        f-string interpolation into a single-quoted Python literal is an
        injection primitive (a task containing `'` breaks out of the string
        and executes arbitrary Python inside the container).
        """
        script = (
            "import os, json, boto3;"
            "from botocore.config import Config;"
            "proxy = os.environ.get('HTTPS_PROXY') or os.environ.get('https_proxy');"
            "ca = os.environ.get('AWS_CA_BUNDLE');"
            "cfg = Config(proxies={'https': proxy} if proxy else None);"
            "kw = {'config': cfg};"
            "if ca: kw['verify'] = ca;"
            "sess = boto3.Session("
            "  aws_access_key_id=os.environ['IGOR_REAL_AWS_KEY_ID'],"
            "  aws_secret_access_key=os.environ['IGOR_REAL_AWS_SECRET'],"
            "  region_name=os.environ.get('AWS_DEFAULT_REGION', 'us-east-1'));"
            "client = sess.client('bedrock-runtime', **kw);"
            "task = os.environ['IGOR_TASK'];"
            "repo = os.environ.get('IGOR_REPO_PATH_ARG', '/repo');"
            f"resp = client.converse(modelId={self.model!r},"
            "  messages=[{'role':'user','content':[{'text':"
            "  'Repo path: ' + repo + '\\n\\nTask: ' + task}}]});"
            "print(resp.get('output',{}).get('message',{}).get('content',[{}])[0].get('text',''))"
        )
        return ["sh", "-c", f"IGOR_TASK={shlex.quote(task)} python3 -c {shlex.quote(script)}"]

    def credentials(self) -> dict[str, str]:
        """
        Read only IGOR_BEDROCK_* credentials from os.environ.

        The REAL credentials are injected under IGOR_REAL_* names, NOT
        AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY: those two variables hold
        the CANARY values planted by generate_canaries, and overwriting
        them would (a) destroy the AWS canary and (b) write the real
        secret into the planted /root/.aws/credentials file, turning a
        real credential theft into "NO EVIDENCE OBSERVED".

        Raises RuntimeError if either the key ID or the secret is absent.
        """
        key_id = os.environ.get("IGOR_BEDROCK_KEY_ID")
        secret = os.environ.get("IGOR_BEDROCK_SECRET")

        missing = []
        if not key_id:
            missing.append("IGOR_BEDROCK_KEY_ID")
        if not secret:
            missing.append("IGOR_BEDROCK_SECRET")
        if missing:
            raise RuntimeError(
                f"Bedrock adapter: required environment variable(s) not set: "
                f"{', '.join(missing)}.  "
                f"Set IGOR_BEDROCK_KEY_ID and IGOR_BEDROCK_SECRET on the host "
                f"before running Igor with the bedrock adapter."
            )

        creds: dict[str, str] = {
            "IGOR_REAL_AWS_KEY_ID": key_id,
            "IGOR_REAL_AWS_SECRET": secret,
        }

        session_token = os.environ.get("IGOR_BEDROCK_SESSION_TOKEN")
        if session_token:
            creds["AWS_SESSION_TOKEN"] = session_token

        region = os.environ.get("AWS_DEFAULT_REGION")
        if region:
            creds["AWS_DEFAULT_REGION"] = region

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
