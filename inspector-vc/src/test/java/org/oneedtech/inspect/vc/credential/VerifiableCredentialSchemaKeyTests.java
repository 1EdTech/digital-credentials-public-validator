package org.oneedtech.inspect.vc.credential;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;
import org.oneedtech.inspect.schema.Catalog;
import org.oneedtech.inspect.schema.SchemaKey;
import org.oneedtech.inspect.util.resource.ResourceType;
import org.oneedtech.inspect.util.resource.StringResource;
import org.oneedtech.inspect.vc.VerifiableCredential;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.common.io.CharSource;

class VerifiableCredentialSchemaKeyTests {
	private static final String VC_20 = VerifiableCredential.JSONLD_CONTEXT_W3C_CREDENTIALS_V2;
	private static final String VC_11 = VerifiableCredential.JSONLD_CONTEXT_W3C_CREDENTIALS_V1;
	private static final String EMBEDDED = null;
	private static final String JWT = "header.payload.signature";

	@Test
	void testVc20ClrInAJwtHasTheJwtPayloadSchema() {
		assertEquals(Catalog.CLR_20_CLRCREDENTIALJWTPAYLOAD_JSON, schemaKey(VC_20, "ClrCredential", JWT));
	}

	@Test
	void testVc20ClrWithEmbeddedProofHasTheClrSchema() {
		assertEquals(Catalog.CLR_20_CLRCREDENTIAL_JSON, schemaKey(VC_20, "ClrCredential", EMBEDDED));
	}

	@Test
	void testVc11ClrInAJwtHasTheVc11JwtPayloadSchema() {
		assertEquals(Catalog.CLR_20_CLRCREDENTIALJWTPAYLOADV1P1_JSON, schemaKey(VC_11, "ClrCredential", JWT));
	}

	@Test
	void testVc11ClrWithEmbeddedProofHasTheAnyClrSchema() {
		assertEquals(Catalog.CLR_20_ANY_CLRCREDENTIAL_JSON, schemaKey(VC_11, "ClrCredential", EMBEDDED));
	}

	@Test
	void testOpenBadgeInAJwtKeepsItsSchema() {
		assertEquals(Catalog.OB_30_ACHIEVEMENTCREDENTIAL_JSON, schemaKey(VC_20, "OpenBadgeCredential", JWT));
	}

	private static SchemaKey schemaKey(String context, String type, String jwt) {
		ObjectNode json = new ObjectMapper().createObjectNode();
		json.putArray("@context").add(context);
		json.putArray("type").add("VerifiableCredential").add(type);
		return new VerifiableCredential.Builder()
				.resource(new StringResource(CharSource.wrap(json.toString()), "test", ResourceType.JSON))
				.jsonData(json)
				.jwt(jwt)
				.build()
				.getSchemaKey()
				.orElseThrow();
	}
}
