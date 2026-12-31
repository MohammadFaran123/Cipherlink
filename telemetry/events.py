
"""Security event definitions for CipherLink."""

from dataclasses import dataclass, field
from enum import Enum
import math
import time


class EventType(Enum):
    ACCEPTED = "accepted"
    REPLAY = "replay"
    OUT_OF_ORDER = "out_of_order"
    AUTH_FAILURE = "authentication_failure"


@dataclass(frozen=True)
class CommunicationEvent:
    """A structured record of a communication security event."""

    event_type: EventType
    sender_id: str | None = None
    sequence_number: int | None = None
    timestamp: float = field(default_factory=time.time)

    def __post_init__(self):
        if not isinstance(self.event_type, EventType):
            raise TypeError("Invalid event type")

        if self.sender_id is not None:
            if not isinstance(self.sender_id, str):
                raise TypeError("Sender ID must be a string")

            if not self.sender_id.strip():
                raise ValueError("Sender ID cannot be empty")

        if self.sequence_number is not None:
            if type(self.sequence_number) is not int:
                raise TypeError("Sequence number must be an integer")

            if self.sequence_number < 0:
                raise ValueError("Sequence number cannot be negative")

        if (
            isinstance(self.timestamp, bool)
            or not isinstance(self.timestamp, (int, float))
            or not math.isfinite(self.timestamp)
        ):
            raise ValueError("Invalid event timestamp")

        # Failed authentication must not be attributed
        # to the unverified sender identity in the packet.
        if self.event_type == EventType.AUTH_FAILURE:
            if self.sender_id is not None:
                raise ValueError(
                    "Authentication failures cannot be attributed "
                    "to an unverified sender"
                )
