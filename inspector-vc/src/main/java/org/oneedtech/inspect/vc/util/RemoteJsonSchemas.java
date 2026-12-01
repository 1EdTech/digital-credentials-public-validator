package org.oneedtech.inspect.vc.util;

import static org.oneedtech.inspect.util.json.ObjectMapperCache.Config.DEFAULT;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.net.URLConnection;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import org.oneedtech.inspect.schema.JsonSchemaMapper;
import org.oneedtech.inspect.schema.JsonSchemaValidatorsConfig;
import org.oneedtech.inspect.util.json.ObjectMapperCache;
import org.oneedtech.inspect.vc.util.RemoteFetchLimits.Deadline;
import org.oneedtech.inspect.vc.util.RemoteFetchLimits.Fetched;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.networknt.schema.AbsoluteIri;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SpecVersionDetector;
import com.networknt.schema.resource.UriSchemaLoader;

/**
 * Loads a JSON schema named by a credential the same way inspector-schema's JsonSchemaBuilder does, except
 * that the schema and every remote {@code $ref} it pulls in are fetched under {@link RemoteFetchLimits}.
 */
public final class RemoteJsonSchemas {
	private static final BoundedUriSchemaLoader LOADER = new BoundedUriSchemaLoader();

	private RemoteJsonSchemas() {
	}

	public static JsonSchema load(String id, Map<String, Boolean> behaviors) throws Exception {
		URI uri = new URI(id);
		JsonNode schemaNode;
		try (InputStream in = LOADER.getSchema(AbsoluteIri.of(id)).getInputStream()) {
			schemaNode = withHttpId(ObjectMapperCache.get(DEFAULT).readTree(in));
		}
		JsonSchemaFactory factory = JsonSchemaFactory.getInstance(SpecVersionDetector.detect(schemaNode),
				builder -> builder
						.schemaMappers(mappers -> mappers.add(new JsonSchemaMapper()))
						.schemaLoaders(loaders -> loaders.add(LOADER)));
		return factory.getSchema(uri, schemaNode, JsonSchemaValidatorsConfig.fromBehaviors(behaviors));
	}

	private static JsonNode withHttpId(JsonNode schema) {
		String id = schema.get("$id").textValue();
		if (!id.startsWith("http")) {
			((ObjectNode) schema).put("$id", "http://" + id);
		}
		return schema;
	}

	private static final class BoundedUriSchemaLoader extends UriSchemaLoader {
		private static final int MAX_REDIRECTS = 5;

		@Override
		protected InputStream openConnectionCheckRedirects(URLConnection first) throws IOException {
			String url = first.getURL().toString();
			return RemoteFetchLimits.fetch(url, limit -> followRedirects(first, url, limit)).openStream();
		}

		private static Fetched followRedirects(URLConnection first, String url, Duration limit) throws IOException {
			AtomicReference<URLConnection> current = new AtomicReference<>(first);
			Deadline deadline = RemoteFetchLimits.deadline(url, limit, () -> {
				if (current.get() instanceof HttpURLConnection) {
					((HttpURLConnection) current.get()).disconnect();
				}
			});
			try {
				URLConnection connection = first;
				for (int redirects = 0;; redirects++) {
					current.set(connection);
					RemoteFetchLimits.applyTimeouts(connection, limit);
					if (connection instanceof HttpURLConnection) {
						((HttpURLConnection) connection).setInstanceFollowRedirects(false);
					}
					InputStream in = connection.getInputStream();
					URL target = redirectTarget(connection);
					if (target == null) {
						try (InputStream body = deadline.guard(in)) {
							return new Fetched(body.readAllBytes(), connection.getContentType(), HttpURLConnection.HTTP_OK);
						}
					}
					((HttpURLConnection) connection).disconnect();
					if (!("http".equals(target.getProtocol()) || "https".equals(target.getProtocol()))
							|| redirects >= MAX_REDIRECTS) {
						throw new SecurityException("illegal URL redirect");
					}
					connection = target.openConnection();
				}
			} catch (IOException e) {
				throw deadline.explain(e);
			} finally {
				deadline.finish();
			}
		}

		private static URL redirectTarget(URLConnection connection) throws IOException {
			if (!(connection instanceof HttpURLConnection)) {
				return null;
			}
			HttpURLConnection http = (HttpURLConnection) connection;
			int status = http.getResponseCode();
			if (status < 300 || status > 307 || status == 306 || status == HttpURLConnection.HTTP_NOT_MODIFIED) {
				return null;
			}
			String location = http.getHeaderField("Location");
			if (location == null) {
				http.disconnect();
				throw new SecurityException("illegal URL redirect");
			}
			return new URL(http.getURL(), location);
		}
	}
}
