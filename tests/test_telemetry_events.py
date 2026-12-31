
import pytest

from telemetry.events import EventType, CommunicationEvent


def test_valid_accepted_event():
    event = CommunicationEvent(
        EventType.ACCEPTED,
        "Alice",
        21
    )

    assert event.sender_id == "Alice"
    assert event.sequence_number == 21


def test_valid_replay_event():
    event = CommunicationEvent(
        EventType.REPLAY,
        "Alice",
        21
    )

    assert event.event_type == EventType.REPLAY


def test_auth_failure_has_no_unverified_sender():
    event = CommunicationEvent(
        EventType.AUTH_FAILURE
    )

    assert event.sender_id is None


def test_invalid_event_type_rejected():
    with pytest.raises(TypeError):
        CommunicationEvent("accepted", "Alice", 21)


def test_negative_sequence_number_rejected():
    with pytest.raises(ValueError):
        CommunicationEvent(
            EventType.ACCEPTED,
            "Alice",
            -1
        )


def test_boolean_sequence_number_rejected():
    with pytest.raises(TypeError):
        CommunicationEvent(
            EventType.ACCEPTED,
            "Alice",
            True
        )


def test_empty_sender_id_rejected():
    with pytest.raises(ValueError):
        CommunicationEvent(
            EventType.ACCEPTED,
            "",
            21
        )
