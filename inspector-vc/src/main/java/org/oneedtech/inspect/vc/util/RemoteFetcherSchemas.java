package org.oneedtech.inspect.vc.util;

import static org.oneedtech.inspect.util.json.ObjectMapperCache.Config.DEFAULT;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.util.Map;

import org.oneedtech.inspect.schema.JsonSchemaMapper;
import org.oneedtech.inspect.schema.JsonSchemaValidatorsConfig;
import org.oneedtech.inspect.util.json.ObjectMapperCache;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.networknt.schema.AbsoluteIri;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SpecVersionDetector;
import com.networknt.schema.resource.InputStreamSource;
import com.networknt.schema.resource.SchemaLoader;

/**
 * Builds a JSON schema named by a credential the way inspector-schema's JsonSchemaBuilder does, except
 * that the schema and every remote {@code $ref} it pulls in are fetched through a {@link RemoteFetcher}.
 */
public final class RemoteFetcherSchemas {

	private RemoteFetcherSchemas() {
	}

	public static JsonSchema load(String id, Map<String, Boolean> behaviors, RemoteFetcher fetcher) throws Exception {
		SchemaLoader loader = new FetcherSchemaLoader(fetcher);
		JsonNode schemaNode;
		try (InputStream in = loader.getSchema(AbsoluteIri.of(id)).getInputStream()) {
			schemaNode = withHttpId(ObjectMapperCache.get(DEFAULT).readTree(in));
		}
		JsonSchemaFactory factory = JsonSchemaFactory.getInstance(SpecVersionDetector.detect(schemaNode),
				builder -> builder
						.schemaMappers(mappers -> mappers.add(new JsonSchemaMapper()))
						.schemaLoaders(loaders -> loaders.add(loader)));
		return factory.getSchema(new URI(id), schemaNode, JsonSchemaValidatorsConfig.fromBehaviors(behaviors));
	}

	private static JsonNode withHttpId(JsonNode schema) {
		String id = schema.get("$id").textValue();
		if (!id.startsWith("http")) {
			((ObjectNode) schema).put("$id", "http://" + id);
		}
		return schema;
	}

	private static final class FetcherSchemaLoader implements SchemaLoader {
		private final RemoteFetcher fetcher;

		FetcherSchemaLoader(RemoteFetcher fetcher) {
			this.fetcher = fetcher;
		}

		@Override
		public InputStreamSource getSchema(AbsoluteIri iri) {
			String scheme = iri.getScheme();
			if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) {
				return null;
			}
			return () -> {
				URI uri = URI.create(iri.toString());
				try (RemoteFetcher.Response response = fetcher.fetch(uri, Map.of("Accept", "application/schema+json, application/json"))) {
					if (!response.isSuccessful()) {
						throw new IOException("HTTP " + response.status() + " from " + uri);
					}
					return new ByteArrayInputStream(response.body().readAllBytes());
				}
			};
		}
	}
}
