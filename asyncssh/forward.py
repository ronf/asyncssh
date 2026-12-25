# Copyright (c) 2013-2026 by Ron Frederick <ronf@timeheart.net> and others.
#
# This program and the accompanying materials are made available under
# the terms of the Eclipse Public License v2.0 which accompanies this
# distribution and is available at:
#
#     http://www.eclipse.org/legal/epl-2.0/
#
# This program may also be made available under the following secondary
# licenses when the conditions for such availability set forth in the
# Eclipse Public License v2.0 are satisfied:
#
#    GNU General Public License, Version 2.0, or any later versions of
#    that license
#
# SPDX-License-Identifier: EPL-2.0 OR GPL-2.0-or-later
#
# Contributors:
#     Ron Frederick - initial implementation, API, and documentation
#     Sean Li - close forwarded peers after local disconnects during setup

"""SSH port forwarding handlers"""

import asyncio
import socket
from types import TracebackType
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Dict, Generic
from typing import Optional, Type, TypeVar, cast
from typing_extensions import Self

from .constants import OPEN_ADMINISTRATIVELY_PROHIBITED
from .misc import ChannelOpenError, SockAddr


if TYPE_CHECKING:
    # pylint: disable=cyclic-import
    from .connection import SSHConnection


SSHForwarderCoro = Callable[..., Awaitable]


class SSHForwardTracker:
    """Base class for observing the lifecycle of a forwarded connection

       A tracker observes a single forwarded connection. A
       `tracker_factory` passed to one of the
       :meth:`forward_local_port() <SSHClientConnection.forward_local_port>`
       or :meth:`forward_remote_port()
       <SSHClientConnection.forward_remote_port>` families of methods
       is called once per forwarded connection and must return a new
       tracker instance, on which asyncssh then calls the hooks below
       for the life of that connection.

       All hooks run inside the asyncio event loop and **must not block**
       (no I/O, no sleeps). They are pure observers: return values are
       ignored and the forwarded data is never altered. Each hook has a
       no-op default, so a subclass need only override the ones it cares
       about. Exceptions raised by a hook are caught and discarded, so a
       buggy tracker can never break forwarding.

       This base class defines the hooks shared by all forward types.
       Use :class:`SSHPortForwardTracker` for forwards with a TCP
       listener and :class:`SSHPathForwardTracker` for forwards with a
       UNIX domain socket listener; they differ only in the signature
       of `connection_made`.

    """

    def connection_lost(self, exc: Optional[Exception]) -> None:
        """Called when the forwarded connection has closed

           :param exc:
               The exception which caused the connection to close, or
               `None` if the connection closed cleanly.
           :type exc: :class:`Exception` or `None`

        """

    def forward_local_bytes(self, data: bytes) -> None:
        """Called for data forwarded from the local side into the tunnel

           :param data:
               A block of bytes received on the local connection and
               about to be sent over the SSH connection. This is called
               once per received block, not once per byte.
           :type data: `bytes`

        """

    def forward_remote_bytes(self, data: bytes) -> None:
        """Called for data forwarded from the tunnel to the local side

           :param data:
               A block of bytes received over the SSH connection and
               about to be written to the local connection. This is
               called once per received block, not once per byte.
           :type data: `bytes`

        """


class SSHPortForwardTracker(SSHForwardTracker):
    """Tracker for forwards with a TCP listener

       Used with
       :meth:`forward_local_port() <SSHClientConnection.forward_local_port>`,
       :meth:`forward_local_port_to_path()
       <SSHClientConnection.forward_local_port_to_path>`,
       :meth:`forward_remote_port() <SSHClientConnection.forward_remote_port>`
       and :meth:`forward_remote_port_to_path()
       <SSHClientConnection.forward_remote_port_to_path>`.

    """

    def connection_made(self, forwarder: 'SSHForwarder',
                        orig_host: str, orig_port: int) -> None:
        """Called when a new TCP connection is accepted on the listener

           :param forwarder:
               The forwarder handling this connection.
           :param orig_host:
               The originating client host.
           :param orig_port:
               The originating client port.
           :type forwarder: :class:`SSHForwarder`
           :type orig_host: `str`
           :type orig_port: `int`

        """


class SSHPathForwardTracker(SSHForwardTracker):
    """Tracker for forwards with a UNIX domain socket listener

       Used with
       :meth:`forward_local_path() <SSHClientConnection.forward_local_path>`,
       :meth:`forward_local_path_to_port()
       <SSHClientConnection.forward_local_path_to_port>`,
       :meth:`forward_remote_path() <SSHClientConnection.forward_remote_path>`
       and :meth:`forward_remote_path_to_port()
       <SSHClientConnection.forward_remote_path_to_port>`.

    """

    def connection_made(self, forwarder: 'SSHForwarder') -> None:
        """Called when a new UNIX domain connection is accepted

           :param forwarder:
               The forwarder handling this connection.
           :type forwarder: :class:`SSHForwarder`

        """


SSHPortForwardTrackerFactory = Callable[[], SSHPortForwardTracker]
SSHPathForwardTrackerFactory = Callable[[], SSHPathForwardTracker]

_Tracker = TypeVar('_Tracker', bound=SSHForwardTracker)


class SSHForwarder(asyncio.BaseProtocol):
    """SSH port forwarding connection handler"""

    def __init__(self, peer: Optional['SSHForwarder'] = None,
                 extra: Optional[Dict[str, Any]] = None):
        self._peer = peer
        self._transport: Optional[asyncio.Transport] = None
        self._inpbuf = b''
        self._eof_received = False

        if peer:
            peer.set_peer(self)

        if extra is None:
            extra = {}

        self._extra = extra

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, _exc_type: Optional[Type[BaseException]],
                        _exc_value: Optional[BaseException],
                        _traceback: Optional[TracebackType]) -> bool:
        self.close()
        return False

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        """Get additional information about the forwarder

           This method returns extra information about the forwarder.
           Currently, the only information available is the value
           ``interface`` for TUN/TAP forwarders, returning the name of the
           local TUN/TAP network interface created for this forwarder.

        """

        return self._extra.get(name, default)

    def set_peer(self, peer: 'SSHForwarder') -> None:
        """Set the peer forwarder to exchange data with"""

        self._peer = peer

    def write(self, data: bytes) -> None:
        """Write data to the transport"""

        if not self._transport:
            return # pragma: no cover

        try:
            self._transport.write(data)
        except OSError: # pragma: no cover
            pass

    def write_eof(self) -> None:
        """Write end of file to the transport"""

        if not self._transport:
            return # pragma: no cover

        try:
            self._transport.write_eof()
        except OSError: # pragma: no cover
            pass

    def was_eof_received(self) -> bool:
        """Return whether end of file has been received or not"""

        return self._eof_received

    def pause_reading(self) -> None:
        """Pause reading from the transport"""

        assert self._transport is not None
        self._transport.pause_reading()

    def resume_reading(self) -> None:
        """Resume reading on the transport"""

        assert self._transport is not None
        self._transport.resume_reading()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        """Handle a newly opened connection"""

        self._transport = cast(Optional['asyncio.Transport'], transport)

        sock = cast(socket.socket, transport.get_extra_info('socket'))

        if sock and sock.family in {socket.AF_INET, socket.AF_INET6}:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def connection_lost(self, exc: Optional[Exception]) -> None:
        """Handle an incoming connection close"""

        if exc and self._peer:
            self._peer.peer_lost(exc)

        self.close()

    def peer_lost(self, exc: Exception) -> None:
        """Handle a peer being closed due to an error"""

    def session_started(self) -> None:
        """Handle session start"""

    def data_received(self, data: bytes,
                      datatype: Optional[int] = None) -> None:
        """Handle incoming data from the transport"""

        # pylint: disable=unused-argument

        if self._peer:
            self._peer.write(data)
        else:
            self._inpbuf += data

    def eof_received(self) -> bool:
        """Handle an incoming end of file from the transport"""

        self._eof_received = True

        if self._peer:
            self._peer.write_eof()

            return not self._peer.was_eof_received()
        else:
            return True

    def pause_writing(self) -> None:
        """Pause writing by asking peer to pause reading"""

        if self._peer: # pragma: no branch
            self._peer.pause_reading()

    def resume_writing(self) -> None:
        """Resume writing by asking peer to resume reading"""

        if self._peer: # pragma: no branch
            self._peer.resume_reading()

    def close(self) -> None:
        """Close this port forwarder"""

        if self._transport:
            self._transport.close()
            self._transport = None

        if self._peer:
            peer = self._peer
            self._peer = None
            peer.close()


class SSHTrackedForwarder(SSHForwarder, Generic[_Tracker]):
    """Forwarder for a local socket which can report events to a tracker"""

    def __init__(self, tracker_factory:
                     Optional[Callable[[], _Tracker]] = None):
        super().__init__()

        self._tracker: Optional[_Tracker] = None
        self._peer_exc: Optional[Exception] = None

        if tracker_factory:
            try:
                self._tracker = tracker_factory()
            except Exception: # pylint: disable=broad-except
                pass

    def _notify_tracker(self, notify: Callable[[_Tracker], None]) -> None:
        """Call a tracker hook, ignoring any exceptions it raises"""

        if self._tracker is not None:
            try:
                notify(self._tracker)
            except Exception: # pylint: disable=broad-except
                pass

    def data_received(self, data: bytes,
                      datatype: Optional[int] = None) -> None:
        """Handle incoming data from the local transport"""

        def notify(tracker: _Tracker) -> None:
            """Report locally forwarded bytes to the tracker"""

            tracker.forward_local_bytes(data)

        self._notify_tracker(notify)

        super().data_received(data, datatype)

    def write(self, data: bytes) -> None:
        """Write tunnel data out to the local transport"""

        def notify(tracker: _Tracker) -> None:
            """Report remotely forwarded bytes to the tracker"""

            tracker.forward_remote_bytes(data)

        if self._transport:
            self._notify_tracker(notify)

        super().write(data)

    def peer_lost(self, exc: Exception) -> None:
        """Remember the error which closed the SSH side of the connection"""

        self._peer_exc = exc

    def connection_lost(self, exc: Optional[Exception]) -> None:
        """Handle a closed local connection

           This can be called a second time when the local transport closes
           after a failure to open a channel, so the tracker is cleared to
           make sure it is only notified once.

        """

        def notify(tracker: _Tracker) -> None:
            """Report the closed connection to the tracker"""

            tracker.connection_lost(exc or self._peer_exc)

        self._notify_tracker(notify)
        self._tracker = None

        super().connection_lost(exc)


class SSHLocalForwarder(SSHTrackedForwarder[_Tracker]):
    """Local forwarding connection handler"""

    def __init__(self, conn: 'SSHConnection', coro: SSHForwarderCoro,
                 tracker_factory: Optional[Callable[[], _Tracker]] = None):
        super().__init__(tracker_factory)

        self._conn = conn
        self._coro = coro

    async def _forward(self, *args: object) -> None:
        """Begin local forwarding"""

        def session_factory() -> SSHForwarder:
            """Return an SSH forwarder"""

            return SSHForwarder(self)

        try:
            await self._coro(session_factory, *args)
        except ChannelOpenError as exc:
            self.connection_lost(exc)
            return

        if not self._transport:
            self.close()
            return

        assert self._peer is not None

        if self._inpbuf:
            self._peer.write(self._inpbuf)
            self._inpbuf = b''

        if self._eof_received:
            self._peer.write_eof()

    def forward(self, *args: object) -> None:
        """Start a task to begin local forwarding"""

        self._conn.create_task(self._forward(*args))


class SSHLocalPortForwarder(SSHLocalForwarder[SSHPortForwardTracker]):
    """Local TCP port forwarding connection handler"""

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        """Handle a newly opened connection"""

        super().connection_made(transport)

        peername = cast(SockAddr, transport.get_extra_info('peername'))

        if not peername:
            # The client has already disconnected
            self._tracker = None
            return

        orig_host, orig_port = peername[:2]

        def notify(tracker: SSHPortForwardTracker) -> None:
            """Report the new connection to the tracker"""

            tracker.connection_made(self, orig_host, orig_port)

        self._notify_tracker(notify)

        # Don't open a channel if the tracker closed the connection
        if self._transport:
            self.forward(orig_host, orig_port)


class SSHLocalPathForwarder(SSHLocalForwarder[SSHPathForwardTracker]):
    """Local UNIX domain socket forwarding connection handler"""

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        """Handle a newly opened connection"""

        super().connection_made(transport)

        def notify(tracker: SSHPathForwardTracker) -> None:
            """Report the new connection to the tracker"""

            tracker.connection_made(self)

        self._notify_tracker(notify)

        # Don't open a channel if the tracker closed the connection
        if self._transport:
            self.forward()


class SSHRemoteForwarder(SSHTrackedForwarder[_Tracker]):
    """Handler for the local end of a tracked remote forward"""

    def __init__(self, tracker_factory: Callable[[], _Tracker],
                 notify_made: Callable[[_Tracker, SSHForwarder], None]):
        super().__init__(tracker_factory)

        self._notify_made = notify_made

    def _report_made(self) -> None:
        """Report the new connection to the tracker"""

        def notify(tracker: _Tracker) -> None:
            """Report the new connection to the tracker"""

            self._notify_made(tracker, self)

        self._notify_tracker(notify)

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        """Handle a newly opened connection to the local destination"""

        super().connection_made(transport)
        self._report_made()

    async def forward(self, coro: SSHForwarderCoro,
                      *args: object) -> SSHForwarder:
        """Connect to the local destination of a remote forward"""

        def peer_factory() -> SSHForwarder:
            """Use this forwarder to handle the local connection"""

            return self

        try:
            forwarder = await coro(peer_factory, *args)
        except ChannelOpenError as exc:
            self._report_made()
            self.connection_lost(exc)
            raise

        # Reject the channel if the tracker closed the connection
        if not self._transport:
            self.close()

            raise ChannelOpenError(OPEN_ADMINISTRATIVELY_PROHIBITED,
                                   'Connection forwarding closed')

        return cast(SSHForwarder, forwarder)


def forward_tracked_remote_port(
        tracker_factory: SSHPortForwardTrackerFactory, orig_host: str,
        orig_port: int, coro: SSHForwarderCoro,
        *args: object) -> Awaitable[SSHForwarder]:
    """Forward a connection from a remote TCP listener, tracking it"""

    def notify_made(tracker: SSHPortForwardTracker,
                    forwarder: SSHForwarder) -> None:
        """Report the new connection to the tracker"""

        tracker.connection_made(forwarder, orig_host, orig_port)

    return SSHRemoteForwarder(tracker_factory, notify_made).forward(coro, *args)


def forward_tracked_remote_path(
        tracker_factory: SSHPathForwardTrackerFactory, coro: SSHForwarderCoro,
        *args: object) -> Awaitable[SSHForwarder]:
    """Forward a connection from a remote UNIX listener, tracking it"""

    def notify_made(tracker: SSHPathForwardTracker,
                    forwarder: SSHForwarder) -> None:
        """Report the new connection to the tracker"""

        tracker.connection_made(forwarder)

    return SSHRemoteForwarder(tracker_factory, notify_made).forward(coro, *args)
