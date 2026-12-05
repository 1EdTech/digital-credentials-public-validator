package org.oneedtech.inspect.vc.util;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.util.Map;

import org.oneedtech.inspect.core.probe.RunContext;
import org.oneedtech.inspect.vc.VCInspector;

/**
 * Fetches documents from http(s) URLs found in a credential: JSON-LD contexts, DID documents and
 * verification methods, credential schemas, status and revocation lists, refreshed credentials,
 * issuer urls and JWT keys.
 *
 * <p>Inject one with {@link VCInspector.InjectionKeys#REMOTE_FETCHER} to decide how these requests
 * are made, for example to set timeouts, cap response sizes or restrict hosts. Sub-inspectors created
 * by the inspector receive the same fetcher. When none is injected, the built-in HTTP access is used.
 *
 * <p>Implementations follow redirects.
 */
@FunctionalInterface
public interface RemoteFetcher {

	/**
	 * Sends a GET request to {@code uri}.
	 *
	 * @param headers request headers, for example {@code Accept}
	 * @return the response, whatever its status; the caller closes it
	 * @throws IOException if no response was received
	 */
	Response fetch(URI uri, Map<String, String> headers) throws IOException;

	/**
	 * @param contentType the Content-Type header, or {@code null}
	 */
	record Response(int status, String contentType, InputStream body) implements Closeable {
		public boolean isSuccessful() {
			return status >= 200 && status < 300;
		}

		@Override
		public void close() throws IOException {
			body.close();
		}
	}

	/**
	 * @return the fetcher injected into the inspector running {@code ctx}, or {@code null}
	 */
	static RemoteFetcher of(RunContext ctx) {
		return ctx.getInspector().getInjectedObject(VCInspector.InjectionKeys.REMOTE_FETCHER);
	}
}
