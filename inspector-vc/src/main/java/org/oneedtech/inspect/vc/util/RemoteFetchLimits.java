package org.oneedtech.inspect.vc.util;

import java.io.ByteArrayInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLConnection;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import org.apache.http.impl.client.CloseableHttpClient;

/**
 * Limits for every remote document the inspector fetches on behalf of a credential
 * (status lists, refresh services, issuer URLs, contexts, verification methods, DID documents, schemas, JWKs).
 * <p>
 * Within one inspection ({@link #withinInspection(Supplier)}) all fetches share one time budget, and each URL is
 * fetched once: later reads of the same URL get the first body (or the first failure). Each fetch gets connect and
 * read timeouts and a deadline of {@code min(FETCH_TIMEOUT, remaining budget)}, which also cuts responses dripping
 * one byte at a time, and each response body gets a size limit. Once the budget is spent, fetches fail without
 * connecting.
 */
public final class RemoteFetchLimits {
	// constraint: badge-platform imports a credential URL within 10 s and its GuardedRemoteDownloader connects within
	// 5 s; Digital Bazaar bedrock-jsonld-document-loader times a fetch out at 5 s
	// https://github.com/digitalbazaar/bedrock-jsonld-document-loader/blob/31d3aadd6dab82917f2d9ca96d3b738fd060c6a0/lib/config.js#L8-L15
	public static final Duration FETCH_TIMEOUT = Duration.ofSeconds(5);
	// constraint: badge-platform gives a credential URL import 10 s, so one inspection may not spend more on fetching
	public static final Duration INSPECTION_BUDGET = Duration.ofSeconds(10);
	// constraint: walt.id CredentialStatusLimits.maxResponseBytes https://github.com/walt-id/waltid-identity/blob/57f4503f42ed02e82817f5aeaef59860ec81150d/waltid-libraries/credentials/waltid-credential-status/src/commonMain/kotlin/id/walt/credentials/status/StatusListTransport.kt#L45
	public static final int MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
	// constraint: walt.id CredentialStatusLimits.maxExpandedBytes, same file #L46
	public static final int MAX_EXPANDED_BYTES = 8 * 1024 * 1024;
	public static final int NO_RESPONSE = -1;

	private static final ThreadLocal<Session> INSPECTION = new ThreadLocal<>();
	private static final ScheduledExecutorService DEADLINES = Executors.newSingleThreadScheduledExecutor(task -> {
		Thread thread = new Thread(task, "remote-fetch-deadline");
		thread.setDaemon(true);
		return thread;
	});

	private RemoteFetchLimits() {
	}

	/**
	 * Runs one inspection with one fetch budget and one fetch cache. Nested calls on the same thread join the
	 * outer inspection.
	 */
	public static <T> T withinInspection(Supplier<T> inspection) {
		if (INSPECTION.get() != null) {
			return inspection.get();
		}
		INSPECTION.set(new Session());
		try {
			return inspection.get();
		} finally {
			INSPECTION.remove();
		}
	}

	public static InputStream openStream(URL url) throws IOException {
		return fetch(url, Map.of()).openStream();
	}

	public static Fetched fetch(URL url, Map<String, String> requestHeaders) throws IOException {
		return fetch(url.toString(), limit -> {
			URLConnection connection = url.openConnection();
			requestHeaders.forEach(connection::setRequestProperty);
			applyTimeouts(connection, limit);
			Deadline deadline = new Deadline(url.toString(), limit, () -> {
				if (connection instanceof HttpURLConnection) {
					((HttpURLConnection) connection).disconnect();
				}
			});
			int status = NO_RESPONSE;
			try {
				InputStream raw = connection.getInputStream();
				status = connection instanceof HttpURLConnection
						? ((HttpURLConnection) connection).getResponseCode()
						: HttpURLConnection.HTTP_OK;
				try (InputStream in = deadline.guard(raw)) {
					return new Fetched(in.readAllBytes(), connection.getContentType(), status);
				}
			} catch (IOException e) {
				IOException failure = deadline.explain(e);
				throw failure instanceof LimitExceeded
						? ((LimitExceeded) failure).afterResponse(status, connection.getContentType())
						: failure;
			} finally {
				deadline.finish();
			}
		});
	}

	/**
	 * Fetches {@code url} through {@code action} unless this inspection already fetched it. {@code action} gets the
	 * time limit for this fetch and must honour it.
	 */
	public static Fetched fetch(String url, FetchAction action) throws IOException {
		Session inspection = INSPECTION.get();
		return (inspection == null ? new Session() : inspection).fetch(url, action);
	}

	public static void applyTimeouts(URLConnection connection, Duration limit) {
		int millis = timeoutMillis(limit);
		connection.setConnectTimeout(millis);
		connection.setReadTimeout(millis);
	}

	/**
	 * Rounds up: a timeout that fires before {@code limit} would leave a sliver of the inspection budget for one
	 * more fetch.
	 */
	static int timeoutMillis(Duration limit) {
		return (int) Math.max(1, (limit.toNanos() + 999_999) / 1_000_000);
	}

	public static Deadline deadline(String document, Duration limit, Runnable abort) {
		return new Deadline(document, limit, abort);
	}

	public static CloseableHttpClient httpClient() {
		return new BoundedHttpClient();
	}

	@FunctionalInterface
	public interface FetchAction {
		Fetched fetch(Duration limit) throws IOException;
	}

	public static final class Fetched {
		private final byte[] body;
		private final String contentType;
		private final int status;

		public Fetched(byte[] body, String contentType, int status) {
			this.body = body;
			this.contentType = contentType;
			this.status = status;
		}

		public InputStream openStream() {
			return new ByteArrayInputStream(body);
		}

		public byte[] body() {
			return body.clone();
		}

		public String contentType() {
			return contentType;
		}

		public int status() {
			return status;
		}
	}

	public static final class LimitExceeded extends IOException {
		private static final long serialVersionUID = 1L;
		private final int status;
		private final String contentType;

		LimitExceeded(String message, Throwable cause) {
			this(message, cause, NO_RESPONSE, null);
		}

		private LimitExceeded(String message, Throwable cause, int status, String contentType) {
			super(message, cause);
			this.status = status;
			this.contentType = contentType;
		}

		LimitExceeded afterResponse(int status, String contentType) {
			return new LimitExceeded(getMessage(), getCause(), status, contentType);
		}

		/**
		 * The Content-Type the server answered with before the limit cut the body off, or {@code null}.
		 */
		public String contentType() {
			return contentType;
		}

		/**
		 * The HTTP status the server answered with before the limit cut the body off, or {@link #NO_RESPONSE}.
		 */
		public int status() {
			return status;
		}

		public static LimitExceeded expanded(String what) {
			return new LimitExceeded(what + " exceeded the " + MAX_EXPANDED_BYTES + "-byte expanded size limit", null);
		}
	}

	private static final class Session {
		private final Map<String, Object> results = new HashMap<>();
		private long spentNanos;

		Fetched fetch(String url, FetchAction action) throws IOException {
			Object earlier = results.get(url);
			if (earlier instanceof Fetched) {
				return (Fetched) earlier;
			}
			if (earlier instanceof IOException) {
				throw again((IOException) earlier);
			}
			long remaining = INSPECTION_BUDGET.toNanos() - spentNanos;
			if (remaining <= 0) {
				LimitExceeded spent = new LimitExceeded("Remote fetch budget of " + INSPECTION_BUDGET.toSeconds()
						+ " s for this inspection is spent; not fetching " + url, null);
				results.put(url, spent);
				throw spent;
			}
			long started = System.nanoTime();
			try {
				Fetched fetched = action.fetch(Duration.ofNanos(Math.min(FETCH_TIMEOUT.toNanos(), remaining)));
				results.put(url, fetched);
				return fetched;
			} catch (IOException e) {
				results.put(url, e);
				throw e;
			} finally {
				spentNanos += System.nanoTime() - started;
			}
		}

		private static IOException again(IOException earlier) {
			return earlier instanceof LimitExceeded
					? new LimitExceeded(earlier.getMessage(), earlier, ((LimitExceeded) earlier).status(),
							((LimitExceeded) earlier).contentType())
					: new IOException(earlier.getMessage(), earlier);
		}
	}

	public static final class Deadline {
		private final String document;
		private final Duration limit;
		private final ScheduledFuture<?> expiry;
		private volatile boolean expired;

		private Deadline(String document, Duration limit, Runnable abort) {
			this.document = document;
			this.limit = limit;
			this.expiry = DEADLINES.schedule(() -> {
				expired = true;
				abort.run();
			}, limit.toNanos(), TimeUnit.NANOSECONDS);
		}

		public void finish() {
			expiry.cancel(false);
		}

		public IOException explain(IOException failure) {
			finish();
			if (expired && !(failure instanceof LimitExceeded)) {
				return new LimitExceeded("Remote document " + document + " was not received within the "
						+ limit.toMillis() + " ms deadline", failure);
			}
			return failure;
		}

		public InputStream guard(InputStream in) {
			return new FilterInputStream(in) {
				private long received;

				@Override
				public int read() throws IOException {
					int b = readChecked(() -> super.read());
					if (b >= 0) {
						count(1);
					}
					return b;
				}

				@Override
				public int read(byte[] buffer, int offset, int length) throws IOException {
					int n = readChecked(() -> super.read(buffer, offset, length));
					if (n > 0) {
						count(n);
					}
					return n;
				}

				@Override
				public long skip(long n) throws IOException {
					long skipped = super.skip(n);
					count(skipped);
					return skipped;
				}

				@Override
				public void close() throws IOException {
					finish();
					super.close();
				}

				private int readChecked(IoRead read) throws IOException {
					if (expired) {
						throw explain(new IOException("deadline passed"));
					}
					try {
						return read.read();
					} catch (IOException e) {
						throw explain(e);
					}
				}

				private void count(long n) throws IOException {
					received += n;
					if (received > MAX_RESPONSE_BYTES) {
						finish();
						throw new LimitExceeded("Remote document " + document + " exceeded the " + MAX_RESPONSE_BYTES
								+ "-byte response size limit", null);
					}
				}
			};
		}
	}

	private interface IoRead {
		int read() throws IOException;
	}
}
