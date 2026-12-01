package org.oneedtech.inspect.vc.util;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Duration;

import org.apache.http.HttpEntity;
import org.apache.http.HttpHost;
import org.apache.http.HttpRequest;
import org.apache.http.HttpVersion;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpUriRequest;
import org.apache.http.client.protocol.HttpClientContext;
import org.apache.http.conn.ClientConnectionManager;
import org.apache.http.entity.ByteArrayEntity;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.apache.http.message.BasicHttpResponse;
import org.apache.http.params.HttpParams;
import org.apache.http.protocol.HttpContext;
import org.oneedtech.inspect.vc.util.RemoteFetchLimits.Deadline;
import org.oneedtech.inspect.vc.util.RemoteFetchLimits.Fetched;

/**
 * Apache HttpClient 4 that fetches through {@link RemoteFetchLimits}: the inspection's budget and fetch cache,
 * request timeouts on every hop, one deadline per execution (redirects included) and a size limit on the body.
 * The body is read whole and handed back in a buffered response.
 */
@SuppressWarnings("deprecation")
final class BoundedHttpClient extends CloseableHttpClient {
	private final CloseableHttpClient delegate = HttpClients.createDefault();

	@Override
	protected CloseableHttpResponse doExecute(HttpHost target, HttpRequest request, HttpContext context)
			throws IOException {
		String url = String.valueOf(request.getRequestLine().getUri());
		Fetched fetched = RemoteFetchLimits.fetch(url, limit -> execute(target, request, context, url, limit));
		return buffered(fetched);
	}

	private Fetched execute(HttpHost target, HttpRequest request, HttpContext context, String url, Duration limit)
			throws IOException {
		int millis = RemoteFetchLimits.timeoutMillis(limit);
		HttpClientContext limited = context == null ? HttpClientContext.create() : HttpClientContext.adapt(context);
		limited.setRequestConfig(RequestConfig.custom()
				.setConnectTimeout(millis)
				.setSocketTimeout(millis)
				.setConnectionRequestTimeout(millis)
				.build());
		Deadline deadline = RemoteFetchLimits.deadline(url, limit, () -> {
			if (request instanceof HttpUriRequest) {
				((HttpUriRequest) request).abort();
			}
		});
		try (CloseableHttpResponse response = delegate.execute(target, request, limited)) {
			HttpEntity entity = response.getEntity();
			byte[] body = new byte[0];
			String contentType = null;
			if (entity != null) {
				try (InputStream in = deadline.guard(entity.getContent())) {
					body = in.readAllBytes();
				}
				contentType = entity.getContentType() == null ? null : entity.getContentType().getValue();
			}
			return new Fetched(body, contentType, response.getStatusLine().getStatusCode());
		} catch (IOException e) {
			throw deadline.explain(e);
		} finally {
			deadline.finish();
		}
	}

	private static CloseableHttpResponse buffered(Fetched fetched) {
		BasicHttpResponse response = new BasicHttpResponse(HttpVersion.HTTP_1_1, fetched.status(), null);
		ByteArrayEntity entity = new ByteArrayEntity(fetched.body());
		entity.setContentType(fetched.contentType());
		response.setEntity(entity);
		return (CloseableHttpResponse) Proxy.newProxyInstance(CloseableHttpResponse.class.getClassLoader(),
				new Class<?>[] { CloseableHttpResponse.class }, (proxy, method, args) -> {
					if ("close".equals(method.getName()) && method.getParameterCount() == 0) {
						return null;
					}
					try {
						return method.invoke(response, args);
					} catch (InvocationTargetException e) {
						throw e.getCause();
					}
				});
	}

	@Override
	public void close() throws IOException {
		delegate.close();
	}

	@Override
	public HttpParams getParams() {
		return delegate.getParams();
	}

	@Override
	public ClientConnectionManager getConnectionManager() {
		return delegate.getConnectionManager();
	}
}
