package org.oneedtech.inspect.vc.probe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.oneedtech.inspect.core.probe.Outcome;
import org.oneedtech.inspect.core.probe.RunContext;
import org.oneedtech.inspect.core.report.ReportItems;
import org.oneedtech.inspect.util.resource.Resource;
import org.oneedtech.inspect.util.resource.ResourceType;
import org.oneedtech.inspect.vc.OB30Inspector;
import org.oneedtech.inspect.vc.Samples;
import org.oneedtech.inspect.vc.VerifiableCredential;
import org.oneedtech.inspect.vc.probe.did.SimpleDidResolver;

public class RevocationListProbeTests {

  /** A revocation list with the bit at index 23 set. */
  private static final String LIST =
      "https://raw.githubusercontent.com/1EdTech/digital-credentials-public-validator/refs/heads/main/inspector-vc/src/test/resources/ob30/bit-string-list/testlist";

  private final ObjectMapper mapper = new ObjectMapper();

  private ReportItems run(String credentialStatus) throws Exception {
    JsonNode root =
        mapper.readTree(
            "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\","
                + "\"https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json\"],"
                + "\"id\":\"urn:uuid:status-test\","
                + "\"type\":[\"VerifiableCredential\",\"OpenBadgeCredential\"],"
                + "\"credentialStatus\":" + credentialStatus + "}");
    Resource resource = Samples.OB30.JSON.SIMPLE_JSON.asFileResource(ResourceType.JSON);
    VerifiableCredential credential =
        new VerifiableCredential.Builder().resource(resource).jsonData(root).build();
    RunContext ctx =
        new RunContext.Builder()
            .put(new OB30Inspector.Builder().build())
            .put(resource)
            .put(RunContextKey.DID_RESOLVER, new SimpleDidResolver(null, null))
            .build();
    return new RevocationListProbe().run(credential, ctx);
  }

  private static String entry(String purpose, int index, String extra) {
    return "{\"type\":\"BitstringStatusListEntry\",\"statusPurpose\":\"" + purpose
        + "\",\"statusListIndex\":\"" + index + "\",\"statusListCredential\":\"" + LIST + "\""
        + extra + "}";
  }

  @Test
  void revokedEntryFails() throws Exception {
    ReportItems items = run(entry("revocation", 23, ""));
    assertEquals(Outcome.FATAL, items.getOutcome());
  }

  @Test
  void entryThatIsNotSetPasses() throws Exception {
    assertEquals(Outcome.VALID, run(entry("revocation", 0, "")).getOutcome());
  }

  @Test
  void suspensionEntryIsChecked() throws Exception {
    // The list's purpose is revocation, so checking this suspension entry must fail with a
    // purpose mismatch; before, suspension entries were skipped and the credential passed.
    ReportItems items = run(entry("suspension", 23, ""));
    assertTrue(items.getOutcome() != Outcome.VALID, "a suspension entry must be checked");
  }

  @Test
  void zeroStatusSizeIsAnError() throws Exception {
    assertEquals(Outcome.ERROR, run(entry("revocation", 23, ",\"statusSize\":0")).getOutcome());
  }

  @Test
  void aPassingEntryDoesNotHideARevokedOne() throws Exception {
    ReportItems items =
        run("[" + entry("revocation", 0, "") + "," + entry("revocation", 23, "") + "]");
    assertEquals(Outcome.FATAL, items.getOutcome());
  }
}
