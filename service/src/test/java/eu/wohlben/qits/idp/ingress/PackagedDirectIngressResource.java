package eu.wohlben.qits.idp.ingress;

import java.io.IOException;
import java.net.ServerSocket;
import java.util.HashMap;
import java.util.Map;

/**
 * {@link DirectIngressResource} for the packaged artifact. Direct ingress binds 443, which a test
 * cannot; this names a free port instead. The launched process takes these values as system
 * properties, so the port overrides the 443 that direct ingress sets.
 */
public class PackagedDirectIngressResource extends DirectIngressResource {

  /** Where the TLS port is parked for the test, which runs in another class loader. */
  static final String TLS_PORT = "qits.test.packaged-direct-ingress.tls-port";

  @Override
  public Map<String, String> start() {
    Map<String, String> values = new HashMap<>(super.start());
    int port;
    try (ServerSocket free = new ServerSocket(0)) {
      port = free.getLocalPort();
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
    System.setProperty(TLS_PORT, Integer.toString(port));
    values.put("quarkus.http.ssl-port", Integer.toString(port));
    return values;
  }
}
