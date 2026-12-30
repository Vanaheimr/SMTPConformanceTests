using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// RFC 5321 §4.1.3: a recipient at an address literal - user@[192.0.2.1], user@[IPv6:2001:db8::1]
    /// - as the relay delivers it: which literals name a host at all (the grammar), the TLS name the
    /// client gives such a host (RFC 6066 §3) and checks its certificate against (RFC 9525 §6.2), and
    /// the policies that apply to a domain only - DANE (RFC 7672 §2.2) and MTA-STS (RFC 8461 §3.4).
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Setup

        /// <summary>
        /// Whether ::1 can be bound here: a container may have IPv6 and no IPv6 loopback.
        /// </summary>
        private static Boolean IPv6LoopbackUsable()
        {
            try
            {
                using var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
                socket.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
                return true;
            }
            catch (SocketException)
            {
                return false;
            }
        }

        /// <summary>
        /// The scripted next hop on the address an address literal names - 127.0.0.1, or ::1 when
        /// the literal is an IPv6 one.
        /// </summary>
        private static ScriptedSmtpServer NextHopAt(String Literal, SmtpServerScript Script)
        {

            var ipv6 = Literal.StartsWith("[IPv6:", StringComparison.OrdinalIgnoreCase) && !Literal.Contains('.') ||
                       Literal == "[::1]";

            if (ipv6)
                Assume.That(IPv6LoopbackUsable(), "no IPv6 loopback on this host");

            return ScriptedSmtpServer.Start(Script, ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback);

        }

        /// <summary>
        /// A certificate for the addresses 127.0.0.1 and ::1 - iPAddress entries of subjectAltName
        /// (RFC 5280 §4.2.1.6) and nothing else - or, without addresses, for mx.literal.test only.
        /// </summary>
        private static X509Certificate2 CertificateFor(Boolean Addresses)
        {

            using var rsa = RSA.Create(2048);

            var request = new CertificateRequest("CN=mx.literal.test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));

            var names = new SubjectAlternativeNameBuilder();
            if (Addresses)
            {
                names.AddIpAddress(IPAddress.Loopback);
                names.AddIpAddress(IPAddress.IPv6Loopback);
            }
            else
                names.AddDnsName("mx.literal.test");
            request.CertificateExtensions.Add(names.Build());

            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(7));

            return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

        }

        private static String Explain(ScriptedSmtpServer Server, SmtpServerScript Script, StubDnsClient Dns, CapturingLogger Log)
            => Explain(Server) +
               $"\nSNI: {String.Join(", ", Script.ServerNames.Select(name => $"\"{name}\""))}" +
               $"\nqueries: {String.Join(", ", Dns.Queries.Select(query => $"{query.Name} {query.Type}"))}" +
               "\n--- client log ---\n" + Log;

        #endregion


        #region O-34: what is no address literal

        public static IEnumerable<TestCaseData> NoAddressLiterals()
        {

            static TestCaseData Case(String Literal, String What)
                => new TestCaseData(Literal).SetName($"No address literal is delivered to: {What} ({Literal})")
                                            .SetProperty("Finding", "O-34");

            yield return Case("[127.1]",            "two Snum, not four");
            yield return Case("[2130706433]",       "one number");
            yield return Case("[0x7f.0.0.1]",       "a Snum in hexadecimal");
            yield return Case("[IPv6:127.0.0.1]",   "an IPv4 address after \"IPv6:\"");
            yield return Case("[::1]",              "an IPv6 address without \"IPv6:\"");

        }


        [TestCaseSource(nameof(NoAddressLiterals))]
        [Description("RFC 5321 §4.1.3: \"IPv4-address-literal = Snum 3(\".\"  Snum)\", \"Snum = 1*3DIGIT ; representing a decimal integer value in the range 0 through 255\", \"IPv6-address-literal = \"IPv6:\" IPv6-addr\" - what the platform reads as an address is none of these, and names no host; RFC 3463 X.1.3: \"The destination address was syntactically invalid\". The message is not delivered")]
        public async Task No_address_literal_is_delivered_to(String Literal)
        {

            var script = new SmtpServerScript();
            await using var server = NextHopAt(Literal, script);
            var dns = new StubDnsClient();

            var result = await SendWith(MxClient(dns, (UInt16) server.Port), Envelope([ "you@" + Literal ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.PermFail), $"{result.ResponseCode} {result.ResponseText}{Explain(server)}");
                Assert.That(script.Transactions, Is.Empty,                        "nothing is handed over" + Explain(server));
            });

        }


        [TestCase("[127.0.0.1]",       TestName = "An IPv4 address literal is delivered to (a guard for O-34)")]
        [TestCase("[IPv6:::1]",        TestName = "An IPv6 address literal is delivered to (a guard for O-34)")]
        [TestCase("[IPv6:0:0:0:0:0:0:0:1]", TestName = "An IPv6 address literal in full is delivered to (a guard for O-34)")]
        [Description("RFC 5321 §4.1.3: an address literal names the host itself - it is delivered to, without an MX lookup")]
        [Property("Finding", "O-34")]
        public async Task An_address_literal_is_delivered_to(String Literal)
        {

            var script = new SmtpServerScript();
            await using var server = NextHopAt(Literal, script);
            var dns = new StubDnsClient();

            var result = await SendWith(MxClient(dns, (UInt16) server.Port), Envelope([ "you@" + Literal ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,                                    Is.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}{Explain(server)}");
                Assert.That(script.Transactions.Count(t => t.DataLines.Count > 0), Is.EqualTo(1),             Explain(server));
                Assert.That(dns.Queries.Where(query => query.Type == org.GraphDefined.Vanaheimr.Hermod.DNS.DNSResourceRecordTypes.MX), Is.Empty, "no MX lookup" + Explain(server));
            });

        }

        #endregion

        #region O-35: the SNI of an address literal

        [TestCase("[127.0.0.1]",  TestName = "No SNI is sent to the host of an IPv4 address literal")]
        [TestCase("[IPv6:::1]",   TestName = "No SNI is sent to the host of an IPv6 address literal")]
        [Description("RFC 6066 §3: \"\"HostName\" contains the fully qualified DNS hostname of the server, as understood by the client\"; \"Literal IPv4 and IPv6 addresses are not permitted in \"HostName\"\" - an address literal has no host name to send, and the text \"[127.0.0.1]\" is none either")]
        [Property("Finding", "O-35")]
        public async Task No_SNI_is_sent_to_the_host_of_an_address_literal(String Literal)
        {

            var script = new SmtpServerScript { Certificate = CertificateFor(Addresses: true) };
            await using var server = NextHopAt(Literal, script);
            var dns = new StubDnsClient();
            var log = new CapturingLogger();

            var client = new SMTPOutboundClient(WithMxPort(new SmtpOutboundConfig {
                                                               LocalHostname              = "relay.hermod.test",
                                                               ConnectTimeoutMs           = 3_000,
                                                               ReadTimeoutMs              = 10_000,
                                                               WriteTimeoutMs             = 3_000,
                                                               RemoteCertificateValidator = (_, _, _, _) => true
                                                           }, (UInt16) server.Port),
                                                null, dns, log);

            var result = await SendWith(client, Envelope([ "you@" + Literal ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,                          Is.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}" + Explain(server, script, dns, log));
                Assert.That(script.Transactions.Select(t => t.Tls), Is.EqualTo(new[] { true }),     "over TLS" + Explain(server, script, dns, log));
                Assert.That(script.ServerNames,                     Is.EqualTo(new[] { "" }),       "a handshake without a server name" + Explain(server, script, dns, log));
            });

        }

        #endregion

        #region O-36: the certificate of the host of an address literal

        /// <summary>
        /// A client that wants a valid certificate of every next hop, under a validator of the
        /// operator's: the chain is the operator's own CA's, and set aside - the name is what the
        /// platform found it to be.
        /// </summary>
        private static SMTPOutboundClient StrictClient(StubDnsClient Dns, UInt16 Port, CapturingLogger Log)

            => new (WithMxPort(new SmtpOutboundConfig {
                                   LocalHostname               = "relay.hermod.test",
                                   ConnectTimeoutMs            = 3_000,
                                   ReadTimeoutMs               = 10_000,
                                   WriteTimeoutMs              = 3_000,
                                   RequireStartTls             = true,
                                   RequireValidCertificate     = true,
                                   RemoteCertificateValidator  = (_, _, _, errors) => (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                               }, Port),
                    null, Dns, Log);

        private static SmtpOutboundConfig WithMxPort(SmtpOutboundConfig Config, UInt16 Port)
        {

            var mxPort = typeof(SmtpOutboundConfig).GetProperty("MxPort", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)
                             ?? throw new InvalidOperationException("SmtpOutboundConfig.MxPort is gone: the test needs another way to set the port of the MX hosts");

            mxPort.SetValue(Config, org.GraphDefined.Vanaheimr.Hermod.IPPort.Parse(Port));

            return Config;

        }


        [TestCase("[127.0.0.1]",  TestName = "A certificate for the address of an IPv4 address literal is valid for its host")]
        [TestCase("[IPv6:::1]",   TestName = "A certificate for the address of an IPv6 address literal is valid for its host")]
        [Description("RFC 9525 §6.2: \"If the reference identifier produces an IP address, the client MUST match the IP address\"; \"An IP-ID reference identifier MUST exactly match the value of an iPAddress entry in subjectAltName\" - the reference identifier of the host of an address literal is its address, and a certificate for that address is valid for it; checked against the text \"[127.0.0.1]\", no certificate is, and a client that wants valid certificates never delivers to an address literal")]
        [Property("Finding", "O-36")]
        public async Task A_certificate_for_the_address_of_an_address_literal_is_valid_for_its_host(String Literal)
        {

            var script = new SmtpServerScript { Certificate = CertificateFor(Addresses: true) };
            await using var server = NextHopAt(Literal, script);
            var dns = new StubDnsClient();
            var log = new CapturingLogger();

            var result = await SendWith(StrictClient(dns, (UInt16) server.Port, log), Envelope([ "you@" + Literal ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,                          Is.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}" + Explain(server, script, dns, log));
                Assert.That(script.Transactions.Select(t => t.Tls), Is.EqualTo(new[] { true }),     Explain(server, script, dns, log));
            });

        }


        [Test(Description = "RFC 9525 §6.2: the address of an address literal is matched against the iPAddress entries of the certificate - a certificate for a DNS name only is not valid for it (a guard for O-36)")]
        [Property("Finding", "O-36")]
        public async Task A_certificate_for_a_name_only_is_not_valid_for_the_host_of_an_address_literal()
        {

            var script = new SmtpServerScript { Certificate = CertificateFor(Addresses: false) };
            await using var server = NextHopAt("[127.0.0.1]", script);
            var dns = new StubDnsClient();
            var log = new CapturingLogger();

            var result = await SendWith(StrictClient(dns, (UInt16) server.Port, log), Envelope([ "you@[127.0.0.1]" ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,                                         Is.Not.EqualTo(SendStatus.Success), Explain(server, script, dns, log));
                Assert.That(script.Transactions.Count(t => t.DataLines.Count > 0), Is.Zero,                            "nothing is handed over" + Explain(server, script, dns, log));
            });

        }

        #endregion

        #region N-10, M-8: DANE and MTA-STS for an address literal

        /// <summary>
        /// A client with DANE on, and the MTA-STS policies it fetches.
        /// </summary>
        private static SMTPOutboundClient DaneClient(StubDnsClient Dns, UInt16 Port, CapturingLogger Log)

            => new (WithMxPort(new SmtpOutboundConfig {
                                   LocalHostname               = "relay.hermod.test",
                                   ConnectTimeoutMs            = 3_000,
                                   ReadTimeoutMs               = 10_000,
                                   WriteTimeoutMs              = 3_000,
                                   EnableDane                  = true,
                                   RemoteCertificateValidator  = (_, _, _, _) => true
                               }, Port),
                    null, Dns, Log);


        [TestCase("[IPv6:::1]",   TestName = "With DANE on, an IPv6 address literal is delivered to")]
        [TestCase("[127.0.0.1]",  TestName = "With DANE on, an IPv4 address literal is delivered to (a guard for N-10)")]
        [Description("RFC 7672 §2.2: \"When the original next-hop destination is an address literal rather than a DNS domain, DANE TLS does not apply. Delivery proceeds using any relevant security policy configured by the MTA administrator.\" - no TLSA lookup, and none that fails: the text \"[IPv6:::1]\" as a domain name is no reason to delay the message")]
        [Property("Finding", "N-10")]
        public async Task With_DANE_on_an_address_literal_is_delivered_to(String Literal)
        {

            var script = new SmtpServerScript();
            await using var server = NextHopAt(Literal, script);
            var dns = new StubDnsClient();
            var log = new CapturingLogger();

            var result = await SendWith(DaneClient(dns, (UInt16) server.Port, log), Envelope([ "you@" + Literal ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,                                         Is.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}" + Explain(server, script, dns, log));
                Assert.That(script.Transactions.Count(t => t.DataLines.Count > 0), Is.EqualTo(1),                  Explain(server, script, dns, log));
                Assert.That(dns.Queries.Where(query => query.Type == org.GraphDefined.Vanaheimr.Hermod.DNS.DNSResourceRecordTypes.TLSA), Is.Empty, "no TLSA lookup" + Explain(server, script, dns, log));
            });

        }


        [TestCase("[IPv6:::1]",   TestName = "No MTA-STS policy is looked for at an IPv6 address literal")]
        [TestCase("[127.0.0.1]",  TestName = "No MTA-STS policy is looked for at an IPv4 address literal (a guard for M-8)")]
        [Description("RFC 8461 §1.1: \"Policy Domain: The domain for which an MTA-STS Policy is defined. This is the next-hop domain\"; §3.4: \"This specification does not provide a means of associating policies with email addresses that employ Address Literals\" - there is no _mta-sts record of \"[IPv6:::1]\" to ask for")]
        [Property("Finding", "M-8")]
        public async Task No_MTA_STS_policy_is_looked_for_at_an_address_literal(String Literal)
        {

            var script = new SmtpServerScript();
            await using var server = NextHopAt(Literal, script);
            var dns = new StubDnsClient();
            var log = new CapturingLogger();

            var result = await SendWith(MxClient(dns, (UInt16) server.Port), Envelope([ "you@" + Literal ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,                                       Is.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}" + Explain(server, script, dns, log));
                Assert.That(dns.Queries.Where(query => query.Name.Contains("_mta-sts", StringComparison.OrdinalIgnoreCase)), Is.Empty, "no TXT record of _mta-sts asked for" + Explain(server, script, dns, log));
            });

        }

        #endregion

    }

}
