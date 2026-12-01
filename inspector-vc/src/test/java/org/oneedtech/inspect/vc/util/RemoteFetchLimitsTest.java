package org.oneedtech.inspect.vc.util;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class RemoteFetchLimitsTest {
	private final Server server = new Server();

	@AfterEach
	void close() throws IOException {
		server.close();
	}

	@Test
	void bodyOverTheSizeLimitFailsWithTheSizeLimit() throws IOException {
		server.mode = Mode.BIG;

		RemoteFetchLimits.LimitExceeded failure = assertThrows(RemoteFetchLimits.LimitExceeded.class,
				() -> RemoteFetchLimits.openStream(server.url("/big")));

		assertTrue(failure.getMessage().contains("exceeded the 2097152-byte response size limit"), failure.getMessage());
	}

	@Test
	void bodyDrippingOneBytePerSecondFailsAtTheDeadline() throws IOException {
		server.mode = Mode.DRIP;

		RemoteFetchLimits.LimitExceeded failure = assertThrows(RemoteFetchLimits.LimitExceeded.class,
				() -> RemoteFetchLimits.openStream(server.url("/drip")));

		assertTrue(failure.getMessage().contains("was not received within the"), failure.getMessage());
	}

	@Test
	void oneInspectionFetchesTheSameUrlOnce() throws IOException {
		server.mode = Mode.SMALL;
		URL url = server.url("/once");

		byte[][] bodies = RemoteFetchLimits.withinInspection(() -> {
			try {
				return new byte[][] { RemoteFetchLimits.openStream(url).readAllBytes(),
						RemoteFetchLimits.openStream(url).readAllBytes() };
			} catch (IOException e) {
				throw new IllegalStateException(e);
			}
		});

		assertEquals(1, server.connections.get());
		assertArrayEquals(bodies[0], bodies[1]);
	}

	@Test
	void fetchAfterTheInspectionBudgetIsSpentFailsWithoutConnecting() throws IOException {
		server.mode = Mode.SILENT;

		IOException third = RemoteFetchLimits.withinInspection(() -> {
			assertThrows(IOException.class, () -> RemoteFetchLimits.openStream(server.url("/first")));
			assertThrows(IOException.class, () -> RemoteFetchLimits.openStream(server.url("/second")));
			return assertThrows(RemoteFetchLimits.LimitExceeded.class,
					() -> RemoteFetchLimits.fetch(server.url("/third"), Map.of()));
		});

		assertEquals(2, server.connections.get());
		assertTrue(third.getMessage().contains("Remote fetch budget of 10 s for this inspection is spent"),
				third.getMessage());
	}

	@Test
	void timeoutsRoundUpToTheWholeMillisecond() throws IOException {
		URLConnection connection = new URL("http://localhost/").openConnection();

		RemoteFetchLimits.applyTimeouts(connection, Duration.ofNanos(4_999_000_001L));

		assertEquals(5000, connection.getConnectTimeout());
		assertEquals(5000, connection.getReadTimeout());
	}

	private enum Mode { SMALL, BIG, DRIP, SILENT }

	private static final class Server implements AutoCloseable {
		private final ServerSocket socket;
		private final AtomicInteger connections = new AtomicInteger();
		private final List<Socket> accepted = new CopyOnWriteArrayList<>();
		private volatile Mode mode = Mode.SMALL;

		Server() {
			try {
				socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
			} catch (IOException e) {
				throw new IllegalStateException(e);
			}
			Thread acceptor = new Thread(this::accept, "remote-fetch-limits-test");
			acceptor.setDaemon(true);
			acceptor.start();
		}

		URL url(String path) throws IOException {
			return new URL("http://" + InetAddress.getLoopbackAddress().getHostAddress() + ":" + socket.getLocalPort()
					+ path);
		}

		private void accept() {
			while (!socket.isClosed()) {
				try {
					Socket connection = socket.accept();
					connections.incrementAndGet();
					accepted.add(connection);
					Thread handler = new Thread(() -> respond(connection));
					handler.setDaemon(true);
					handler.start();
				} catch (IOException closed) {
					return;
				}
			}
		}

		private void respond(Socket connection) {
			try (connection) {
				InputStream in = connection.getInputStream();
				StringBuilder head = new StringBuilder();
				int b;
				while (head.indexOf("\r\n\r\n") < 0 && (b = in.read()) != -1) {
					head.append((char) b);
				}
				OutputStream out = connection.getOutputStream();
				switch (mode) {
				case SMALL:
					write(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
					break;
				case BIG:
					int length = RemoteFetchLimits.MAX_RESPONSE_BYTES + 1;
					write(out, "HTTP/1.1 200 OK\r\nContent-Length: " + length + "\r\nConnection: close\r\n\r\n");
					out.write(new byte[length]);
					break;
				case DRIP:
					write(out, "HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n");
					while (!connection.isClosed()) {
						Thread.sleep(1000);
						write(out, " ");
					}
					break;
				case SILENT:
					in.transferTo(OutputStream.nullOutputStream());
					break;
				}
			} catch (IOException | InterruptedException closed) {
				return;
			}
		}

		private static void write(OutputStream out, String text) throws IOException {
			out.write(text.getBytes(StandardCharsets.US_ASCII));
			out.flush();
		}

		@Override
		public void close() throws IOException {
			socket.close();
			for (Socket connection : accepted) {
				connection.close();
			}
		}
	}
}
