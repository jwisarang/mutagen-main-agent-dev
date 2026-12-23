from mutagen.adapters.agent_hook import AgentHookAdapter
from mutagen.adapters.ai_eval import AiEvalAdapter
from mutagen.adapters.iac_policy import IacPolicyAdapter
from mutagen.adapters.secrets import SecretsAdapter

ADAPTERS = {cls.name: cls for cls in (SecretsAdapter, IacPolicyAdapter, AgentHookAdapter, AiEvalAdapter)}
