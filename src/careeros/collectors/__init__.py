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
from careeros.collectors.transport import (
    DEFAULT_GITHUB_API_HOST,
    HttpResponse,
    HttpTransport,
    RateLimitedGitHubClient,
    UrllibGitHubTransport,
    validate_trusted_github_url,
)

__all__ = [
    "CollectedRepositoryEvidence",
    "CollectionContinuationState",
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
    "TokenScheme",
    "UrllibGitHubTransport",
    "validate_trusted_github_url",
]
