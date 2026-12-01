package org.oneedtech.inspect.tcp.vc;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.jupiter.api.Test;
import org.oneedtech.inspect.core.Inspector.Behavior;
import org.oneedtech.inspect.util.json.ObjectMapperCache;
import org.oneedtech.inspect.util.resource.ResourceType;
import org.oneedtech.inspect.util.resource.StringResource;
import org.oneedtech.inspect.vc.VCInspector;
import org.oneedtech.inspect.vc.util.RemoteFetcher;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.common.io.CharSource;

/**
 * Checks that the OB 3.0 and CLR inspectors a TCP inspection creates use the injected {@link RemoteFetcher}.
 */
public class TCPRemoteFetcherTests {
	private static final ObjectMapper MAPPER = ObjectMapperCache.get(ObjectMapperCache.Config.DEFAULT);

	@Test
	void containedCredentialsUseTheInjectedFetcher() throws Exception {
		List<String> requested = new CopyOnWriteArrayList<>();
		RemoteFetcher fetcher = (URI uri, Map<String, String> headers) -> {
			requested.add(uri.toString());
			return new RemoteFetcher.Response(404, null, new ByteArrayInputStream(new byte[0]));
		};
		ObjectNode tcp = (ObjectNode) read("tcp/LER-RS_V2_UC008_portability.json");
		ObjectNode subject = (ObjectNode) tcp.get("credentialSubject");
		ObjectNode badge = (ObjectNode) subject.get("certifications").get(0).get("verifications").get(0);
		((ObjectNode) badge.get("issuer")).put("url", "https://fetcher.example/badge-issuer-home");
		ObjectNode clr = (ObjectNode) read("tcp/clr-simple.json");
		((ArrayNode) clr.get("credentialSchema")).addObject()
				.put("id", "https://fetcher.example/clr-schema.json")
				.put("type", "1EdTechJsonSchemaValidator2019");
		((ArrayNode) subject.get("educationAndLearnings").get(0).get("verifications")).set(0, clr);

		new TCPInspector.Builder()
				.set(Behavior.VALIDATOR_FAIL_FAST, false)
				.inject(VCInspector.InjectionKeys.REMOTE_FETCHER, fetcher)
				.build()
				.run(new StringResource(CharSource.wrap(MAPPER.writeValueAsString(tcp)), "tcp.json", ResourceType.JSON));

		assertTrue(requested.contains("https://fetcher.example/badge-issuer-home"), () -> "requested: " + requested);
		assertTrue(requested.contains("https://fetcher.example/clr-schema.json"), () -> "requested: " + requested);
	}

	private static JsonNode read(String path) throws IOException {
		try (InputStream in = TCPRemoteFetcherTests.class.getClassLoader().getResourceAsStream(path)) {
			return MAPPER.readTree(in);
		}
	}
}
