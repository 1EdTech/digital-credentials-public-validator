package org.oneedtech.inspect.tcp.vc.schema;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.common.io.Resources;
import com.networknt.schema.AbsoluteIri;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SpecVersion.VersionFlag;
import com.networknt.schema.resource.InputStreamSource;
import com.networknt.schema.resource.SchemaLoader;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.oneedtech.inspect.schema.JsonSchemaValidatorsConfig;
import org.oneedtech.inspect.schema.SchemaKey;
import org.oneedtech.inspect.schema.SchemaType;

/**
 * Builds the TCP JSON schemas from the bundled catalog.
 *
 * <p>The HR Open schemas declare bare relative $ids that do not match their file names: {@code
 * TrustedCareerProfileType.json} declares {@code "$id": "TrustedCareerProfileType"}. Loaded through
 * inspector-schema's JsonSchemaCache, two things break:
 *
 * <ul>
 *   <li>JsonSchemaBuilder turns a $id that does not start with "http" into "http://" + $id, so
 *       every relative $ref resolves under a host such as
 *       http://VerifiableCredentialTrustedCareerProfileType/ and is never found in the catalog.
 *   <li>Even with the right base, networknt registers each schema under its $id, without
 *       ".json", and then cannot find it when a $ref asks for "TrustedCareerProfileType.json#".
 * </ul>
 *
 * <p>Either way the referenced schemas were skipped without a validation error. This loader
 * serves catalog files by their canonical URL and replaces a relative $id with that URL, so $ids
 * and $refs agree.
 */
public final class TCPJsonSchemas {

  private static final ObjectMapper MAPPER = new ObjectMapper();

  private static final Map<String, SchemaKey> CATALOG =
      TCPCatalog.ALL.stream()
          .filter(key -> key.getType() == SchemaType.JSON)
          .collect(
              Collectors.toMap(SchemaKey::getCanonicalURI, Function.identity(), (a, b) -> a));

  private static final JsonSchemaFactory FACTORY =
      JsonSchemaFactory.getInstance(
          VersionFlag.V202012,
          builder -> builder.schemaLoaders(loaders -> loaders.add(new CatalogLoader())));

  private static final Map<String, JsonSchema> CACHE = new ConcurrentHashMap<>();

  private TCPJsonSchemas() {}

  /** Returns the schema for a TCP catalog key, with all its $refs resolvable. */
  public static JsonSchema get(SchemaKey key) {
    return CACHE.computeIfAbsent(
        key.getCanonicalURI(),
        uri ->
            FACTORY.getSchema(
                SchemaLocation.of(uri), JsonSchemaValidatorsConfig.fromBehaviors(Map.of())));
  }

  private static final class CatalogLoader implements SchemaLoader {
    @Override
    public InputStreamSource getSchema(AbsoluteIri iri) {
      String uri = iri.toString();
      SchemaKey key = CATALOG.get(uri);
      if (key == null) {
        return null;
      }
      return () -> {
        JsonNode node;
        try (InputStream in = Resources.getResource(key.getCatalogPath()).openStream()) {
          node = MAPPER.readTree(in);
        }
        JsonNode id = node.get("$id");
        if (node.isObject() && id != null && id.isTextual() && !id.textValue().contains(":")) {
          ((ObjectNode) node).put("$id", uri);
        }
        return new ByteArrayInputStream(MAPPER.writeValueAsBytes(node));
      };
    }
  }
}
