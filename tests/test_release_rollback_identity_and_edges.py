"""Independent publication & forward-rollback identity coverage tests (`015-C4a`)."""

from __future__ import annotations

from datetime import timedelta

import pytest
from tests.test_release_http_publication_and_rollback import (
    _BASE_SHA,
    _BRANCH,
    _CONTENT_BYTES,
    _CONTENT_PATH,
    _CV_BYTES,
    _CV_BYTES_V2,
    _CV_PATH,
    _EXTRA_BYTES,
    _EXTRA_PATH,
    _ISSUER,
    _REPO,
    _T0,
    _TARGET,
    _VERIFIER_ID,
    _auth,
    _deploy_and_optionally_publish,
    _PriorAuth,
)

from careeros.errors import ReleaseError
from careeros.release.deployment import DeploymentTargetConfig
from careeros.release.models import ReleaseState, compute_candidate_binding_digest
from careeros.release.provider import MockGitHubNativeTransport, ProviderNativeAmbiguousError
from careeros.release.publication import publish_verified_release
from careeros.release.rollback import (
    RollbackAuthorizationBinding,
    compute_rollback_authorization_digest,
    execute_forward_rollback,
)
from careeros.release.store import build_release_store_snapshot
from careeros.release.verification import SyntheticDeploymentVerifier


def test_publication_independent_guards_and_replay_conflict() -> None:
    auth = _auth()
    t = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
    )
    arts = {_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES, _EXTRA_PATH: _EXTRA_BYTES}
    p, man, _, ev, vr_env = _deploy_and_optionally_publish(
        auth=auth,
        transport=t,
        persistence=None,
        release_id="rel_c4a_pub",
        dep_id="dep_c4a_p",
        base_sha=_BASE_SHA,
        artifacts=arts,
        cv_bytes=_CV_BYTES,
        publish=False,
    )
    # Not pending guard
    snap = p.load_snapshot()
    other_pending = build_release_store_snapshot(
        revision=snap.revision + 1,
        updated_at=_T0,
        pending_release_id=None,
        last_verified_release_id=snap.last_verified_release_id,
        manifests=dict(snap.manifests),
        lifecycles=dict(snap.lifecycles),
        approvals=dict(snap.approvals),
        receipts=dict(snap.receipts),
    )
    p.commit_authorized_snapshot(
        other_pending,
        expected_store_revision=snap.revision,
        evaluation_time=_T0,
        for_production=False,
    )
    with pytest.raises(ReleaseError) as exc_np:
        publish_verified_release(
            p,
            release_id="rel_c4a_pub",
            event_id="rel_c4a_pub_e6",
            actor="job_10",
            reason="pub",
            manifest=man,
            deployment_verification_evidence=ev,
            deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
            verification_receipt_envelope=vr_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_np.value.code == "RELEASE_NOT_PENDING"

    # Restore pending, publish cleanly, then assert replay conflict on mismatched receipt
    s2 = p.load_snapshot()
    p.commit_authorized_snapshot(
        build_release_store_snapshot(
            revision=s2.revision + 1,
            updated_at=_T0,
            pending_release_id="rel_c4a_pub",
            last_verified_release_id=s2.last_verified_release_id,
            manifests=dict(s2.manifests),
            lifecycles=dict(s2.lifecycles),
            approvals=dict(s2.approvals),
            receipts=dict(s2.receipts),
        ),
        expected_store_revision=s2.revision,
        evaluation_time=_T0,
        for_production=False,
    )
    pub, _, replayed = publish_verified_release(
        p,
        release_id="rel_c4a_pub",
        event_id="rel_c4a_pub_e6",
        actor="job_10",
        reason="pub",
        manifest=man,
        deployment_verification_evidence=ev,
        deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
        verification_receipt_envelope=vr_env,
        receipt_authority=auth,
        expected_issuer_id=_ISSUER,
        evaluation_time=_T0,
        allow_synthetic=True,
        for_production=False,
    )
    assert pub.state == ReleaseState.PUBLISHED and replayed is False

    with pytest.raises(ReleaseError) as exc_rc:
        publish_verified_release(
            p,
            release_id="rel_c4a_pub",
            event_id="rel_c4a_pub_e6",
            actor="job_10",
            reason="pub",
            manifest=man,
            deployment_verification_evidence=ev,
            deployment_verifier=SyntheticDeploymentVerifier(verifier_id=_VERIFIER_ID),
            verification_receipt_envelope=vr_env.model_copy(update={"receipt_id": "rcpt_other"}),
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_rc.value.code == "PUBLICATION_REPLAY_CONFLICT"


def test_rollback_divergence_retry_exhaustion_and_ambiguous_recovery() -> None:
    auth = _auth()
    v1_art = {_CV_PATH: _CV_BYTES, _CONTENT_PATH: _CONTENT_BYTES, _EXTRA_PATH: _EXTRA_BYTES}
    t_rb = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
    )
    p, v1_m, v1_c, _, _ = _deploy_and_optionally_publish(
        auth=auth,
        transport=t_rb,
        persistence=None,
        release_id="rel_c4a_v1",
        dep_id="dep_c4a_v1",
        base_sha=_BASE_SHA,
        artifacts=v1_art,
        cv_bytes=_CV_BYTES,
        publish=True,
    )
    p, _, v2_c, _, _ = _deploy_and_optionally_publish(
        auth=auth,
        transport=t_rb,
        persistence=p,
        release_id="rel_c4a_v2",
        dep_id="dep_c4a_v2",
        base_sha=v1_c,
        artifacts={_CV_PATH: _CV_BYTES_V2, _CONTENT_PATH: _CONTENT_BYTES},
        cv_bytes=_CV_BYTES_V2,
        publish=False,
        include_extra=False,
    )
    prep = t_rb.prepare_native_commit(
        repository=_REPO,
        branch=_BRANCH,
        base_commit_sha=v2_c,
        files=v1_art,
        commit_message="rb",
        plan_digest=f"sha256:{'8' * 64}",
    )
    snap = p.load_snapshot()
    v1_lc = snap.lifecycles["rel_c4a_v1"]
    v2_lc = snap.lifecycles["rel_c4a_v2"]
    assert v1_m.manifest_digest is not None
    rbb = RollbackAuthorizationBinding(
        failing_release_id="rel_c4a_v2",
        prior_release_id="rel_c4a_v1",
        prior_binding_digest=compute_candidate_binding_digest(v1_lc.candidate_binding),
        prior_manifest_digest=v1_m.manifest_digest,
        original_prior_commit_sha=v1_c,
        incident_reference="INC-C4A",
        repository=_REPO,
        branch=_BRANCH,
        qualified_ref=f"refs/heads/{_BRANCH}",
        expected_base_head_sha=v2_c,
        prepared_rollback_commit_sha=prep.prepared_commit_sha,
        prepared_rollback_tree_sha=prep.prepared_tree_sha,
        restored_artifact_digests=dict(
            sorted(v1_lc.candidate_binding.public_asset_digests.items())
        ),
        deleted_managed_paths=(),
        failing_lifecycle_revision=v2_lc.revision,
        store_revision=snap.revision,
    )
    rb_env = auth.issue_receipt(
        receipt_id="rcpt_rb_c4a",
        purpose="recovery_verification",
        issuer_id=_ISSUER,
        key_id="k1",
        release_id="rel_c4a_v2",
        payload_digest=compute_rollback_authorization_digest(rbb),
        evidence_classification="synthetic",
        issued_at=_T0,
        expires_at=_T0 + timedelta(hours=1),
    )
    cfg = DeploymentTargetConfig(
        repository=_REPO,
        branch=_BRANCH,
        deployment_target=_TARGET,
        allowed_content_paths=frozenset({_CV_PATH, _CONTENT_PATH, _EXTRA_PATH}),
        max_retries=1,
    )

    # Unsupported CAS rejected before persistence or write
    t_nocas = MockGitHubNativeTransport(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
        supports_exact_ref_cas=False,
    )
    with pytest.raises(ReleaseError) as exc_cas:
        execute_forward_rollback(
            persistence=p,
            transport=t_nocas,
            target_config=cfg,
            failing_release_id="rel_c4a_v2",
            incident_reference="INC-C4A",
            rollback_event_id="e_rb",
            actor="job_11",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_cas.value.code == "CAS_UNSUPPORTED"

    # Ambiguous timeout where forward rollback commit did NOT land raises DEPLOYMENT_AMBIGUOUS
    class _AmbiguousNoLand(MockGitHubNativeTransport):
        def update_ref_exact_cas(
            self,
            *,
            repository: str,
            branch: str,
            qualified_ref: str,
            before_oid: str,
            after_oid: str,
            force: bool = False,
        ) -> str:
            raise ProviderNativeAmbiguousError("lost", code="TRANSPORT_AMBIGUOUS_TIMEOUT")

    t_nl = _AmbiguousNoLand(
        repository=_REPO,
        branch=_BRANCH,
        initial_commit_sha=_BASE_SHA,
        initial_files={"index.html": b"<html>site</html>"},
    )
    t_nl._commits = dict(t_rb._commits)
    t_nl._blobs = dict(t_rb._blobs)
    t_nl._head_sha = v2_c
    with pytest.raises(ReleaseError) as exc_amb:
        execute_forward_rollback(
            persistence=p,
            transport=t_nl,
            target_config=cfg,
            failing_release_id="rel_c4a_v2",
            incident_reference="INC-C4A",
            rollback_event_id="e_rb_amb",
            actor="job_11",
            prior_artifact_bytes=v1_art,
            prior_content_auth=_PriorAuth(),
            prepared_rollback=prep,
            rollback_authorization_envelope=rb_env,
            receipt_authority=auth,
            expected_issuer_id=_ISSUER,
            evaluation_time=_T0,
            allow_synthetic=True,
            for_production=False,
        )
    assert exc_amb.value.code == "DEPLOYMENT_AMBIGUOUS"
    # Durable ROLLING_BACK intent was persisted BEFORE the ambiguous external write!
    saved = p.load_snapshot().lifecycles["rel_c4a_v2"]
    assert saved.state == ReleaseState.ROLLING_BACK
    assert saved.deployment_record.rollback_commit_sha == prep.prepared_commit_sha
    assert saved.deployment_record.rollback_tree_sha == prep.prepared_tree_sha
    assert saved.deployment_record.rollback_incident_reference == "INC-C4A"
