package org.oneedtech.inspect.tcp.vc.schema;

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.common.io.Resources;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.ValidationMessage;
import java.util.Set;
import org.junit.jupiter.api.Test;

public class TCPJsonSchemasTest {

	/*
	 * The schema tree is only enforced if the $refs to TrustedCareerProfileType.json and
	 * tcp/VerifiableCredentialBaseV2Type.json resolve. When they did not, these errors
	 * were silently skipped.
	 */
	@Test
	void nestedSchemasAreEnforced() throws Exception {
		ObjectMapper mapper = new ObjectMapper();
		ObjectNode credential = (ObjectNode) mapper.readTree(
				Resources.getResource("tcp/tcp-v2-job-embedded.json"));
		credential.put("validFrom", "not-a-date");
		ObjectNode subject = (ObjectNode) credential.get("credentialSubject");
		subject.putObject("trustedCareerProfile").put("person", "not-an-object");

		JsonSchema schema = TCPJsonSchemas.get(TCPCatalog.TCP_VC_V2_JSON);
		Set<ValidationMessage> messages = schema.validate(credential);

		assertTrue(hasErrorFrom(messages, "/TrustedCareerProfileType.json#"), messages.toString());
		assertTrue(hasErrorFrom(messages, "/tcp/VerifiableCredentialBaseV2Type.json#"), messages.toString());
		assertTrue(hasErrorFrom(messages, "/tcp/ResumePersonBaseType.json#"), messages.toString());
	}

	private static boolean hasErrorFrom(Set<ValidationMessage> messages, String schemaPath) {
		return messages.stream().anyMatch(m -> m.getSchemaLocation().toString().contains(schemaPath));
	}
}
