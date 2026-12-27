"""Authorised read-only data collectors (`MOD-01`)."""

from careeros.collectors.github import MANIFEST_CANDIDATES, GitHubCollector
from careeros.collectors.models import (
    CollectedRepositoryEvidence,
    CollectionContinuationState,
    ContributionEvidence,
    DiscoveryPolicy,
    GitHubCollectionResult,
    GitHubTokenCredential,
    TokenScheme,
)
from careeros.collectors.qualification import (
    CollectorQualificationResult,
    qualify_live_github_collector_readonly,
    run_collector_qualification_from_env,
)
from careeros.collectors.transport import (
    DEFAULT_GITHUB_API_HOST,
    HttpResponse,
    HttpTransport,
    RateLimitedGitHubClient,
    ReadOnlyGitHubTransport,
    UrllibGitHubTransport,
    validate_trusted_github_url,
)

__all__ = [
    "CollectedRepositoryEvidence",
    "CollectionContinuationState",
    "CollectorQualificationResult",
    "ContributionEvidence",
    "DEFAULT_GITHUB_API_HOST",
    "DiscoveryPolicy",
    "GitHubCollectionResult",
    "GitHubCollector",
    "GitHubTokenCredential",
    "HttpResponse",
    "HttpTransport",
    "MANIFEST_CANDIDATES",
    "RateLimitedGitHubClient",
    "ReadOnlyGitHubTransport",
    "TokenScheme",
    "UrllibGitHubTransport",
    "qualify_live_github_collector_readonly",
    "run_collector_qualification_from_env",
    "validate_trusted_github_url",
]
