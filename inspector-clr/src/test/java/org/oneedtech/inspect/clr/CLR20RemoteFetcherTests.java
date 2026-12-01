package org.oneedtech.inspect.clr;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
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

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.common.io.CharSource;

/**
 * Checks that a CLR inspection reads remote documents through the injected {@link RemoteFetcher},
 * also for the credentials it contains.
 */
public class CLR20RemoteFetcherTests {
	private static final ObjectMapper MAPPER = ObjectMapperCache.get(ObjectMapperCache.Config.DEFAULT);

	@Test
	void clrAndContainedCredentialUseTheInjectedFetcher() throws Exception {
		List<String> requested = new CopyOnWriteArrayList<>();
		RemoteFetcher fetcher = (URI uri, Map<String, String> headers) -> {
			requested.add(uri.toString());
			return new RemoteFetcher.Response(404, null, new ByteArrayInputStream(new byte[0]));
		};
		ObjectNode clr;
		try (InputStream in = getClass().getClassLoader().getResourceAsStream("clr20/simple.json")) {
			clr = (ObjectNode) MAPPER.readTree(in);
		}
		clr.putObject("refreshService")
				.put("id", "https://fetcher.example/clr-refresh")
				.put("type", "1EdTechCredentialRefresh");
		ObjectNode contained = (ObjectNode) clr.get("credentialSubject").get("verifiableCredential").get(0);
		((ObjectNode) contained.get("issuer")).put("url", "https://fetcher.example/contained-issuer-home");

		new CLR20Inspector.Builder()
				.set(Behavior.VALIDATOR_FAIL_FAST, false)
				.inject(VCInspector.InjectionKeys.REMOTE_FETCHER, fetcher)
				.build()
				.run(new StringResource(CharSource.wrap(MAPPER.writeValueAsString(clr)), "clr.json", ResourceType.JSON));

		assertTrue(requested.contains("https://fetcher.example/clr-refresh"), () -> "requested: " + requested);
		assertTrue(requested.contains("https://fetcher.example/contained-issuer-home"), () -> "requested: " + requested);
	}
}
