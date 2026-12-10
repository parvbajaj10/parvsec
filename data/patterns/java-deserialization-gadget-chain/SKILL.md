---
name: java-deserialization-gadget-chain
description: >-
  Java native deserialization of untrusted input reaching a gadget chain:
  ObjectInputStream.readObject / readUnshared (or a framework that wraps it -
  RMI, JMX, JMS/ActiveMQ, a Serializable HTTP/session/cookie payload) fed
  attacker bytes while a known gadget library (commons-collections, spring-core,
  groovy, commons-beanutils, ROME, c3p0) is on the classpath. The magic bytes are
  0xACED (binary) or rO0AB (base64). RCE class, not a maybe.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "java-kotlin-reviewer"
language_agnostic: false
cwe: ["CWE-502"]
applicable_languages: ["java", "kotlin"]
applicable_frameworks: ["rmi", "jmx", "jms", "activemq", "spring", "commons-collections"]
applicable_repos: ["all"]
---

# Java deserialization gadget chain

## What This Checks

Untrusted bytes reaching Java's native deserialization while a gadget library is
present. Two ingredients, both required:

1. **A native-deserialization sink on attacker input.** `ObjectInputStream(...)
   .readObject()` / `.readUnshared()` on a request body, header, cookie, uploaded
   file, queue message, RMI/JMX call, or a `Serializable` session/view state. Also
   the framework wrappers: JNDI/RMI lookups, `JMSObjectMessage.getObject()`,
   Spring's `SerializingConverter`/HTTP invoker, XStream/SnakeYAML/Kryo when
   configured to instantiate arbitrary types.
2. **A gadget on the classpath.** commons-collections 3.1-3.2.1 / 4.0,
   commons-beanutils, spring-core + spring-beans, groovy, ROME, c3p0, hibernate,
   click, vaadin, etc. The gadget turns "deserialize an object" into "run a
   command" via `InvokerTransformer`, `TemplatesImpl`, and friends (the ysoserial
   payload families).

The moment both exist and the input is attacker-reachable, this is RCE - the
gadget does the rest.

## Detection Pattern

```bash
# 1. The sink: native readObject / ObjectInputStream on non-trusted streams
grep -rniE 'ObjectInputStream|readObject|readUnshared|readResolve|\
XMLDecoder|SerializationUtils\.deserialize|SerializingConverter|\
JMSObjectMessage|getObject\(\)|HttpInvokerServiceExporter|readExternal' \
  --include='*.java' --include='*.kt' .
# 2. Framework surfaces that deserialize remote data
grep -rniE 'RMI|Naming\.lookup|JMXConnector|InitialContext\(|lookup\(|\
ActiveMQ|JmsTemplate|readValue.*enableDefaultTyping|SnakeYAML|new Yaml\(\)|\
XStream|Kryo' --include='*.java' --include='*.kt' .
# 3. Gadget libraries on the classpath (this is what makes it exploitable)
grep -rniE 'commons-collections|commons-beanutils|groovy|rome|c3p0|\
spring-core|spring-beans|hibernate-core|click-nodeps' \
  pom.xml build.gradle build.gradle.kts **/pom.xml 2>/dev/null
# 4. Magic bytes if you have a captured payload:  0xACED / base64 "rO0AB"
grep -rlE 'rO0AB' . 2>/dev/null
```

## Heuristics

- Both halves are needed to rate high. A `readObject` on a fully trusted, internal
  stream is lower; a gadget lib with no untrusted deserialization sink is a
  dependency smell, not RCE. The finding is the INTERSECTION.
- Reachability decides severity: request body / cookie / header / upload / queue /
  RMI port exposed to attackers = critical RCE. An internal admin-only stream is
  lower but still note the gadget exposure.
- A look-alike-safe custom `readObject`/`resolveClass` that does NOT restrict types
  is not a mitigation. Only an allowlist `ObjectInputFilter` (JEP 290) /
  `ValidatingObjectInputStream` with a positive allowlist counts.
- `enableDefaultTyping()` on Jackson, SnakeYAML `new Yaml()` (no SafeConstructor),
  and XStream without a type allowlist are the same class through a different door.
- Do not confuse with safe data formats: plain JSON/XML deserialized into fixed
  DTOs with no polymorphic typing is not this pattern.

## False Positive Guidance

- A JEP 290 `ObjectInputFilter` (or Apache `ValidatingObjectInputStream`) with a
  POSITIVE allowlist of expected classes is applied to the stream - gadget classes
  cannot instantiate. Confirm it is an allowlist, not a denylist of a few names.
- The stream is genuinely trusted (in-process, or authenticated + integrity-checked
  before deserialization, e.g. a MAC over the bytes verified first).
- No gadget library is on the classpath and none is transitively pulled - reduces
  to a lower-severity "unsafe API" note rather than RCE (still worth flagging, since
  a future dependency can arm it).
- The code deserializes into a fixed type with no polymorphism (Jackson without
  default typing, JAXB to a known schema) - not native gadget-reachable.

## Remediation Template

Do not deserialize untrusted data with native Java serialization. Replace with a
data-only format (JSON/Protobuf) bound to fixed types with no polymorphic typing.
Where native serialization is unavoidable, install a JEP 290 `ObjectInputFilter`
with a strict class allowlist, run with the minimum classpath, and remove unused
gadget libraries. For Jackson disable default typing; for SnakeYAML use
`SafeConstructor`; for XStream configure a type permission allowlist. Authenticate
and integrity-check any serialized blob before it is read.

## References

- CWE-502: Deserialization of Untrusted Data
- ysoserial (gadget payload catalogue); Oracle JEP 290 (Serialization Filtering)
- OWASP Deserialization Cheat Sheet; "Java Unmarshaller Security" (Marshalsec)
