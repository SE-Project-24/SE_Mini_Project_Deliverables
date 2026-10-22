"""Unit tests for agent session metadata retention and pruning (issue #14, FR-13, SAD D-02)."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from pps_agent.cli import main
from pps_agent.session import Session
from pps_agent.session_store import SessionStore


def make_session(
    agent_id: str = "local",
    interface: str = "eth0",
    minutes_ago: int = 0,
    session_id=None,
    file_path: Path | None = None,
) -> Session:
    sid = session_id or uuid4()
    start = datetime.now(UTC) - timedelta(minutes=minutes_ago)
    stop = start + timedelta(seconds=10)
    fp = file_path or Path(f"/tmp/captures/{sid}/capture.pcapng")
    return Session(
        id=sid,
        interface=interface,
        start_time=start,
        stop_time=stop,
        file_path=fp,
        agent_id=agent_id,
        packet_count=100,
        byte_count=15000,
    )


def test_session_to_and_from_dict():
    session = make_session()
    data = session.to_dict()

    assert data["id"] == str(session.id)
    assert data["agent_id"] == "local"
    assert data["interface"] == "eth0"
    assert data["packet_count"] == 100
    assert data["byte_count"] == 15000
    assert data["artifacts_expired"] is False
    assert data["status"] == "completed"

    restored = Session.from_dict(data)
    assert restored.id == session.id
    assert restored.agent_id == session.agent_id
    assert restored.interface == session.interface
    assert restored.start_time == session.start_time
    assert restored.stop_time == session.stop_time
    assert restored.file_path == session.file_path


def test_save_and_get_session(tmp_path):
    db_file = tmp_path / "sessions.db"
    session = make_session()

    with SessionStore(db_file) as store:
        saved = store.save(session)
        assert saved.id == session.id

        fetched = store.get(session.id)
        assert fetched is not None
        assert fetched.id == session.id
        assert fetched.agent_id == "local"
        assert fetched.interface == "eth0"
        assert fetched.start_time == session.start_time
        assert fetched.stop_time == session.stop_time
        assert fetched.file_path == session.file_path
        assert fetched.packet_count == 100


def test_metadata_survives_restart(tmp_path):
    """Metadata survives store close and restart (SAD D-02, SAD 438)."""
    db_file = tmp_path / "sessions.db"
    session = make_session(minutes_ago=5)

    store1 = SessionStore(db_file)
    store1.save(session)
    store1.close()

    # Reopen brand new instance
    store2 = SessionStore(db_file)
    loaded = store2.get(session.id)
    store2.close()

    assert loaded is not None
    assert loaded.id == session.id
    assert loaded.start_time == session.start_time


def test_list_sessions_returns_newest_first_and_respects_limit(tmp_path):
    db_file = tmp_path / "sessions.db"
    sessions = [make_session(minutes_ago=i) for i in range(10)]

    with SessionStore(db_file) as store:
        for s in reversed(sessions):
            store.save(s, auto_prune=False)

        listed = store.list_sessions(limit=5)
        assert len(listed) == 5
        # Newest first (minutes_ago=0, then 1, 2...)
        assert listed[0].id == sessions[0].id
        assert listed[1].id == sessions[1].id


def test_retention_limit_prunes_older_sessions_beyond_50(tmp_path):
    """Retains metadata for the last 50 sessions per agent; older pruned (FR-13)."""
    db_file = tmp_path / "sessions.db"
    retention = 50

    with SessionStore(db_file, retention_limit=retention) as store:
        # Create 60 sessions with increasing timestamps
        created = [make_session(agent_id="agent-1", minutes_ago=60 - i) for i in range(60)]
        for s in created:
            store.save(s)

        # Total retained sessions should now be exactly 50
        assert store.count("agent-1") == retention

        # The retained sessions must be the 50 most recent (indices 10 to 59)
        retained = store.list_sessions(agent_id="agent-1", limit=100)
        assert len(retained) == retention
        retained_ids = {s.id for s in retained}

        expected_retained_ids = {s.id for s in created[10:]}
        assert retained_ids == expected_retained_ids

        # The 10 oldest sessions (indices 0 to 9) must have been pruned
        for pruned in created[:10]:
            assert store.get(pruned.id) is None


def test_multi_agent_retention_isolation(tmp_path):
    """Retention is enforced per agent independently (SAD 6.5)."""
    db_file = tmp_path / "sessions.db"
    retention = 50

    with SessionStore(db_file, retention_limit=retention) as store:
        # 55 sessions for agent-alpha
        for i in range(55):
            store.save(make_session(agent_id="agent-alpha", minutes_ago=i))

        # 30 sessions for agent-beta
        for i in range(30):
            store.save(make_session(agent_id="agent-beta", minutes_ago=i))

        assert store.count("agent-alpha") == 50
        assert store.count("agent-beta") == 30
        assert store.count() == 80


def test_prune_removes_physical_artifacts_when_requested(tmp_path):
    db_file = tmp_path / "sessions.db"
    results_dir = tmp_path / "results"
    results_dir.mkdir()

    sessions = []
    for i in range(3):
        sid = uuid4()
        sdir = results_dir / str(sid)
        sdir.mkdir()
        pcap = sdir / "capture.pcapng"
        pcap.write_bytes(b"data")
        s = make_session(session_id=sid, minutes_ago=10 - i, file_path=pcap)
        sessions.append(s)

    with SessionStore(db_file) as store:
        for s in sessions:
            store.save(s, auto_prune=False)

        # Keep only the newest 1 session, remove artifacts
        pruned_ids = store.prune(keep_last=1, remove_artifacts=True)
        assert len(pruned_ids) == 2

        # Oldest 2 folders should be deleted
        assert not (results_dir / str(sessions[0].id)).exists()
        assert not (results_dir / str(sessions[1].id)).exists()
        # Newest should remain
        assert (results_dir / str(sessions[2].id) / "capture.pcapng").exists()


def test_expire_artifacts_marks_flag(tmp_path):
    db_file = tmp_path / "sessions.db"
    sessions = [make_session(minutes_ago=10 - i) for i in range(5)]

    with SessionStore(db_file) as store:
        for s in sessions:
            store.save(s, auto_prune=False)

        expired = store.expire_artifacts(keep_last=2)
        assert len(expired) == 3

        listed = store.list_sessions(limit=5)
        # 2 newest not expired
        assert listed[0].artifacts_expired is False
        assert listed[1].artifacts_expired is False
        # 3 older marked expired
        assert listed[2].artifacts_expired is True
        assert listed[3].artifacts_expired is True
        assert listed[4].artifacts_expired is True


def test_cli_sessions_list_and_prune(tmp_path, capsys):
    results_dir = tmp_path / "res"
    results_dir.mkdir()
    db_path = results_dir / "sessions.db"

    with SessionStore(db_path) as store:
        for i in range(5):
            store.save(make_session(minutes_ago=5 - i), auto_prune=False)

    # Test CLI sessions list
    rc = main(["sessions", "list", "--results-root", str(results_dir)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Retained sessions (5):" in out

    # Test CLI sessions prune
    rc = main(["sessions", "prune", "--keep", "2", "--results-root", str(results_dir)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Pruned 3 older session(s)" in out

    # List again
    main(["sessions", "list", "--results-root", str(results_dir)])
    out = capsys.readouterr().out
    assert "Retained sessions (2):" in out


def test_cli_sessions_help(capsys):
    rc = main(["sessions"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "usage:" in out
