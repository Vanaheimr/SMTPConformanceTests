using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 8460 from the other end: the TLS reports other sending MTAs deliver to the rua
    /// mailbox of a domain of this server, as Hermod's server reads them when
    /// <c>EnableTlsRptIngestion</c> is on - the mail of §5.3 (multipart/report,
    /// report-type="tlsrpt", application/tlsrpt+gzip or +json), its MIME (RFC 2045, RFC 2046,
    /// RFC 2049) and the JSON of §4.4. Sent over the wire to the MTA port; what was read shows
    /// in the server's log - "TLS-RPT report ingested from ..." with the counts - and the
    /// reports it keeps. The reports are signed, as §3 requires it, by the suite's own signer;
    /// one that is not is to be ignored. Hostile input too: a gzip bomb, deep JSON, broken gzip.
    /// </summary>
    [TestFixture]
    public sealed class IncomingTlsRptTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { EnableTlsRptIngestion = true };


        #region Setup

        private const String Reporter = "mail.sender.example";

        private TestDkimKey reporterKey = null!;

        [OneTimeSetUp]
        public void PublishTheReportersKey()
        {
            reporterKey = new TestDkimKey(Reporter, "tlsrpt");
            Publish(reporterKey, "v=DKIM1; k=rsa; ");
        }

        [OneTimeTearDown]
        public void DisposeTheKey()
            => reporterKey?.Dispose();

        private void Publish(TestDkimKey Key, String TagsBeforeKey)
            => Server.Dns.Answer(Key.RecordName, DNSResourceRecordTypes.TXT, Key.Record(TagsBeforeKey));

        /// <summary>
        /// The JSON of RFC 8460 §4.4, with the values of the example in Appendix B: one MTA-STS
        /// policy, 5326 sessions that went well, 303 that did not - 100 of them for an expired
        /// certificate.
        /// </summary>
        private static String Json(String Organization)

            => $$"""
                 {"organization-name":"{{Organization}}","date-range":{"start-datetime":"2016-04-01T00:00:00Z","end-datetime":"2016-04-01T23:59:59Z"},"contact-info":"sts-reporting@company-x.example","report-id":"5065427c-23d3-47ca-b6e0-946ea0e8c4be","policies":[{"policy":{"policy-type":"sts","policy-string":["version: STSv1","mode: testing","mx: *.mail.company-y.example","max_age: 86400"],"policy-domain":"company-y.example","mx-host":["*.mail.company-y.example"]},"summary":{"total-successful-session-count":5326,"total-failure-session-count":303},"failure-details":[{"result-type":"certificate-expired","sending-mta-ip":"2001:db8:abcd:0012::1","receiving-mx-hostname":"mx1.mail.company-y.example","failed-session-count":100},{"result-type":"starttls-not-supported","sending-mta-ip":"2001:db8:abcd:0013::1","receiving-mx-hostname":"mx2.mail.company-y.example","receiving-ip":"203.0.113.56","failed-session-count":200,"additional-information":"https://reports.company-x.example/report_info?id=5065427c-23d3#StarttlsNotSupported"},{"result-type":"validation-failure","sending-mta-ip":"198.51.100.62","receiving-ip":"203.0.113.58","receiving-mx-hostname":"mx-backup.mail.company-y.example","failed-session-count":3,"failure-reason-code":"X509_V_ERR_PROXY_PATH_LENGTH_EXCEEDED"}]}]}
                 """;

        /// <summary>
        /// The report mail of RFC 8460 §5.3.1: multipart/report, report-type="tlsrpt", its
        /// Content-Type folded as in the example, a text/plain part and the report part.
        /// </summary>
        private static String Mail(String ReportPart, String Preamble = "This is a multipart message in MIME format.\r\n")

            => "From: tlsrpt@mail.sender.example\r\n" +
               "To: tlsrpt@hermod.test\r\n" +
               "Date: Fri, 09 May 2017 16:54:30 -0800\r\n" +
               $"Message-ID: <{Guid.NewGuid():N}@mail.sender.example>\r\n" +
               "Subject: Report Domain: hermod.test\r\n" +
               "    Submitter: mail.sender.example\r\n" +
               "    Report-ID: <735ff.e317+bf22029@mail.sender.example>\r\n" +
               "TLS-Report-Domain: hermod.test\r\n" +
               "TLS-Report-Submitter: mail.sender.example\r\n" +
               "MIME-Version: 1.0\r\n" +
               "Content-Type: multipart/report; report-type=\"tlsrpt\";\r\n" +
               "    boundary=\"----=_NextPart_000_024E_01CC9B0A.AFE54C00\"\r\n" +
               "\r\n" +
               Preamble +
               "\r\n" +
               "------=_NextPart_000_024E_01CC9B0A.AFE54C00\r\n" +
               "Content-Type: text/plain; charset=\"us-ascii\"\r\n" +
               "Content-Transfer-Encoding: 7bit\r\n" +
               "\r\n" +
               "This is an aggregate TLS report from mail.sender.example\r\n" +
               "\r\n" +
               "------=_NextPart_000_024E_01CC9B0A.AFE54C00\r\n" +
               ReportPart + "\r\n" +
               "------=_NextPart_000_024E_01CC9B0A.AFE54C00--\r\n";

        private static String GzipPart(Byte[] Gzipped)

            => "Content-Type: application/tlsrpt+gzip\r\n" +
               "Content-Transfer-Encoding: base64\r\n" +
               "Content-Disposition: attachment;\r\n" +
               "    filename=\"mail.sender.example!hermod.test!1459468800!1459555199.json.gz\"\r\n" +
               "\r\n" +
               Convert.ToBase64String(Gzipped, Base64FormattingOptions.InsertLineBreaks).Replace("\r\n", "\r\n").TrimEnd() + "\r\n";

        private static Byte[] Gzip(String Text)
        {
            using var output = new MemoryStream();
            using (var gzip = new GZipStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
                gzip.Write(Encoding.UTF8.GetBytes(Text));
            return output.ToArray();
        }

        /// <summary>
        /// Quoted-printable (RFC 2045 §6.7): "=" as =3D, lines of at most 76 characters ending
        /// in a soft line break "=".
        /// </summary>
        private static String QuotedPrintable(String Text)
        {

            var output = new StringBuilder();
            var line   = 0;

            foreach (var c in Text)
            {
                var encoded = c == '=' ? "=3D" : c.ToString();
                if (line + encoded.Length > 75)
                {
                    output.Append("=\r\n");
                    line = 0;
                }
                output.Append(encoded);
                line += encoded.Length;
            }

            return output.ToString();

        }

        /// <summary>
        /// Send the report mail to tlsrpt@hermod.test, signed by its reporter (RFC 8460 §3); the
        /// final reply.
        /// </summary>
        private Task<(SmtpReply Reply, RawSmtpClient Client)> SendAsync(String Message)
            => SendAsIsAsync(reporterKey.Sign(Message));

        private async Task<(SmtpReply Reply, RawSmtpClient Client)> SendAsIsAsync(String Message)
        {
            var client = await Server.ConnectAndEhloAsync("mail.sender.example");
            return (await client.SendMailAsync("tlsrpt@mail.sender.example", "tlsrpt@hermod.test", Message), client);
        }

        /// <summary>
        /// The log line that says the report of this organization was read - null if none came.
        /// </summary>
        private async Task<String?> IngestedAsync(String Organization, TimeSpan? Timeout = null)
        {

            var deadline = DateTime.UtcNow + (Timeout ?? TimeSpan.FromSeconds(5));

            while (true)
            {

                if (Server.Log.Lines.FirstOrDefault(line => line.Contains($"TLS-RPT report ingested from {Organization}:", StringComparison.Ordinal)) is { } found)
                    return found;

                if (DateTime.UtcNow >= deadline)
                    return null;

                await Task.Delay(20);

            }

        }

        private String ReceivedDirectory
            => Path.Combine(Server.Config.MailStoragePath, "tls-reports-received");

        #endregion


        #region The report mail

        [Test(Description = "RFC 8460 §5.3: multipart/report; report-type=\"tlsrpt\" with the report as \"application/tlsrpt+gzip\", base64, as the example of §5.3.1 - read: the counts of the summary and the failure-details of §4.4")]
        public async Task A_gzipped_report_as_the_example_of_5_3_1_is_read()
        {

            var organization          = Marker();
            var (reply, client)       = await SendAsync(Mail(GzipPart(Gzip(Json(organization)))));
            await using var _client   = client;
            var ingested              = await IngestedAsync(organization);

            Assert.That(reply.Code, Is.EqualTo(250), Explain(client));
            Assert.That(ingested,   Is.Not.Null, Explain(client));
            Assert.Multiple(() => {
                Assert.That(ingested,                                     Does.Contain(": 5326 successful, 303 failed session(s) across 1 policy block(s)"));
                Assert.That(Server.Log.Lines,                             Has.Some.Contains("[sts company-y.example]: certificate-expired × 100 (mx=mx1.mail.company-y.example, from=2001:db8:abcd:0012::1)"));
                Assert.That(Server.Log.Lines,                             Has.Some.Contains("[sts company-y.example]: validation-failure × 3 (mx=mx-backup.mail.company-y.example, from=198.51.100.62)"));
                Assert.That(Directory.GetFiles(ReceivedDirectory, $"*{organization}*.json"), Has.Length.EqualTo(1), "the report is kept");
            });

        }


        [Test(Description = "RFC 8460 §5.3: \"the second part is machine readable with a new media type defined called \"application/tlsrpt+json\"\" - an uncompressed report, 7bit in lines of its own, is read too")]
        public async Task An_uncompressed_report_is_read()
        {

            var organization          = Marker();
            var (reply, client)       = await SendAsync(Mail("Content-Type: application/tlsrpt+json\r\n\r\n" + Json(organization).Replace(",\"", ",\r\n \"") + "\r\n"));
            await using var _client   = client;

            Assert.That(reply.Code, Is.EqualTo(250), Explain(client));
            Assert.That(await IngestedAsync(organization) ?? "no report read", Does.Contain(": 5326 successful, 303 failed session(s)"), Explain(client));

        }


        [Test(Description = "RFC 8460 §5.3: application/tlsrpt+json; RFC 2049 §2: a MIME-conformant agent MUST \"decode all received data encoded by either quoted-printable or base64\" - a report in quoted-printable (its one JSON line is longer than the 998 octets RFC 5322 §2.1.1 allows, so it must be encoded) is read")]
        [Property("Finding", "I-3")]
        public async Task A_quoted_printable_report_is_read()
        {

            var organization          = Marker();
            var (reply, client)       = await SendAsync(Mail("Content-Type: application/tlsrpt+json\r\n" +
                                                             "Content-Transfer-Encoding: quoted-printable\r\n" +
                                                             "\r\n" +
                                                             QuotedPrintable(Json(organization)) + "\r\n"));
            await using var _client   = client;

            Assert.That(reply.Code, Is.EqualTo(250), Explain(client));
            Assert.That(await IngestedAsync(organization) ?? "no report read", Does.Contain(": 5326 successful, 303 failed session(s)"), Explain(client));

        }


        [Test(Description = "RFC 2046 §5.1.1: multipart-body := [preamble CRLF] dash-boundary ..., preamble := discard-text; \"implementations must ignore anything that appears before the first boundary delimiter line\" - a report written into the preamble is not the report")]
        [Property("Finding", "I-7")]
        public async Task The_preamble_is_not_read_as_a_report()
        {

            var organization          = Marker();
            var forged                = Marker();
            var (reply, client)       = await SendAsync(Mail(GzipPart(Gzip(Json(organization))),
                                                             Preamble: "Content-Type: application/tlsrpt+json\r\n\r\n" + Json(forged).Replace("5326", "1") + "\r\n"));
            await using var _client   = client;

            var real                  = await IngestedAsync(organization);
            var preamble              = await IngestedAsync(forged, TimeSpan.FromSeconds(1));

            Assert.That(reply.Code, Is.EqualTo(250), Explain(client));
            Assert.Multiple(() => {
                Assert.That(real,     Is.Not.Null, "the report in the report part is read");
                Assert.That(preamble, Is.Null,     "the one in the preamble is not");
            });

        }


        [Test(Description = "RFC 8460 §4.4: the JSON report - organization-name, date-range (RFC 3339), contact-info, report-id, policies with policy-type, policy-domain, mx-host, the summary's two counts and each failure-details entry - read field for field (TlsRptIngestor.Ingest, as the server calls it)")]
        public void The_fields_of_4_4_are_read()
        {

            var directory = Directory.CreateTempSubdirectory("tlsrpt-received-").FullName;

            try
            {

                var report = new TlsRptIngestor(directory, new CapturingLogger()).Ingest(EMailMessage.Parse(Mail(GzipPart(Gzip(Json("Company-X"))))));

                Assert.That(report, Is.Not.Null);
                Assert.Multiple(() => {
                    Assert.That(report!.OrganizationName,  Is.EqualTo("Company-X"));
                    Assert.That(report.ReportId,           Is.EqualTo("5065427c-23d3-47ca-b6e0-946ea0e8c4be"));
                    Assert.That(report.ContactInfo,        Is.EqualTo("sts-reporting@company-x.example"));
                    Assert.That(report.StartDateTime,      Is.EqualTo(new DateTimeOffset(2016, 4, 1, 0, 0, 0, TimeSpan.Zero)));
                    Assert.That(report.EndDateTime,        Is.EqualTo(new DateTimeOffset(2016, 4, 1, 23, 59, 59, TimeSpan.Zero)));
                    var policy = report.Policies.Single();
                    Assert.That(policy.PolicyType,         Is.EqualTo("sts"));
                    Assert.That(policy.PolicyDomain,       Is.EqualTo("company-y.example"));
                    Assert.That(policy.MxHosts,            Is.EqualTo(new[] { "*.mail.company-y.example" }));
                    Assert.That((policy.SuccessCount, policy.FailureCount), Is.EqualTo((5326L, 303L)));
                    Assert.That(policy.Failures,           Has.Count.EqualTo(3));
                    Assert.That(policy.Failures[1],        Is.EqualTo(new TlsRptReceivedFailure("starttls-not-supported", "2001:db8:abcd:0013::1", "mx2.mail.company-y.example", "203.0.113.56", 200)));
                });

            }
            finally
            {
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }


        [Test(Description = "RFC 8460 §5.3, §4.4: the report Hermod's own TlsRptReportService sends is read back by Hermod's ingestor - the counts it reported")]
        public async Task The_report_Hermod_writes_is_read_back()
        {

            var directory = Directory.CreateTempSubdirectory("tlsrpt-roundtrip-").FullName;

            try
            {

                var log      = new CapturingLogger();
                var dns      = new StubDnsClient();
                var queue    = new CapturingMailQueue();
                var service  = new TlsRptReportService(new TlsRptAggregator(Path.Combine(directory, "state.json"), log),
                                                       new TlsRptResolver(dns, log),
                                                       queue,
                                                       new TlsRptReportingOptions("Hermod conformance", "TLS Reports <tls-reports@relay.hermod.test>",
                                                                                  "tls-reports@relay.hermod.test", "relay.hermod.test",
                                                                                  "mailto:postmaster@relay.hermod.test", TimeSpan.FromDays(1)),
                                                       log);

                var name = "_smtp._tls.policy.test";
                dns.Answer(name, org.GraphDefined.Vanaheimr.Hermod.DNS.DNSResourceRecordTypes.TXT,
                           new org.GraphDefined.Vanaheimr.Hermod.DNS.TXT(org.GraphDefined.Vanaheimr.Hermod.DNS.DNSServiceName.Parse(name),
                                                                        org.GraphDefined.Vanaheimr.Hermod.DNS.DNSQueryClasses.IN,
                                                                        TimeSpan.FromHours(1), "v=TLSRPTv1; rua=mailto:tlsrpt@policy.test"));

                service.Record(new TlsRptEvent("policy.test", TlsRptPolicyType.Sts, "mx.policy.test", "192.0.2.25", "198.51.100.1", true,  null));
                service.Record(new TlsRptEvent("policy.test", TlsRptPolicyType.Sts, "mx.policy.test", "192.0.2.25", "198.51.100.1", true,  null));
                service.Record(new TlsRptEvent("policy.test", TlsRptPolicyType.Sts, "mx.policy.test", "192.0.2.25", "198.51.100.1", false, "certificate-expired"));
                await service.GenerateAndSendAsync(CancellationToken.None);

                var mail   = queue.Queued.Single();
                var report = new TlsRptIngestor(Path.Combine(directory, "received"), log).Ingest(EMailMessage.Parse(mail.MessageContent));

                Assert.That(report, Is.Not.Null, mail.MessageContent);
                Assert.Multiple(() => {
                    Assert.That(report!.OrganizationName,                       Is.EqualTo("Hermod conformance"));
                    Assert.That((report.TotalSuccess, report.TotalFailure),     Is.EqualTo((2L, 1L)));
                    Assert.That(report.Policies.Single().PolicyDomain,          Is.EqualTo("policy.test"));
                    Assert.That(report.Policies.Single().Failures.Single().ResultType, Is.EqualTo("certificate-expired"));
                });

            }
            finally
            {
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }

        #endregion

        #region I-9: the signature of the reporting domain

        private const String RFC8460_3 = "RFC 8460 §3: \"Reports sent via SMTP MUST contain a valid DomainKeys Identified Mail (DKIM) [RFC6376] signature by the reporting domain. Reports lacking such a signature MUST be ignored by the recipient. DKIM signatures MUST NOT use the \"l=\" attribute to limit the body length used in the signature. This ensures attackers cannot append extraneous or misleading data to a report without breaking the signature.\"";

        [TestCase("none")]
        [TestCase("of another domain")]
        [TestCase("broken on the way")]
        [TestCase("without a key in the DNS")]
        [TestCase("with l=")]
        [Description(RFC8460_3 + " - it is mail all the same, and delivered; what is ignored is what it reports")]
        [Property("Finding", "I-9")]
        public async Task A_report_without_a_valid_signature_of_the_reporting_domain_is_ignored(String Signature)
        {

            var organization = Marker();
            var mail         = Mail(GzipPart(Gzip(Json(organization))));
            var signed       = mail;

            switch (Signature)
            {

                case "of another domain":
                    using (var key = new TestDkimKey("attacker.example", "own"))
                    {
                        Publish(key, "v=DKIM1; k=rsa; ");
                        signed = key.Sign(mail);
                    }
                    break;

                case "broken on the way":
                    signed = reporterKey.Sign(mail).Replace("This is an aggregate TLS report", "This is another TLS report");
                    break;

                case "without a key in the DNS":
                    using (var key = new TestDkimKey(Reporter, "unpublished"))
                        signed = key.Sign(mail);
                    break;

                case "with l=":
                    signed = reporterKey.Sign(mail, tags => tags + $"; l={TestDkimKey.RelaxedLength(mail)}");
                    break;

            }

            var (reply, client)       = await SendAsIsAsync(signed);
            await using var _client   = client;
            var ingested              = await IngestedAsync(organization, TimeSpan.FromSeconds(1));

            Assert.That(reply.Code, Is.EqualTo(250), Explain(client));
            Assert.Multiple(() => {
                Assert.That(ingested, Is.Null);
                Assert.That(Directory.Exists(ReceivedDirectory)
                                ? Directory.GetFiles(ReceivedDirectory, $"*{organization}*")
                                : [],
                            Is.Empty, "nor is it kept");
            });

        }


        [TestCase(Reporter,          "v=DKIM1; k=rsa; s=email; ")]
        [TestCase(Reporter,          "v=DKIM1; k=rsa; s=tlsrpt; ")]
        [TestCase(Reporter,          "v=DKIM1; k=rsa; s=*; ")]
        [TestCase("sender.example",  "v=DKIM1; k=rsa; ")]
        [Description("RFC 8460 §3: \"The DKIM TXT record SHOULD contain the appropriate service type declaration, \"s=tlsrpt\". If not present, the receiving system MAY ignore reports lacking that service type.\" - a report signed with such a key is read, and with one for any mail; so is one whose signature names the organization, as the domain of the key")]
        [Property("Finding", "I-9")]
        public async Task A_report_with_a_valid_signature_of_the_reporting_domain_is_read(String Domain, String KeyRecord)
        {

            using var key             = new TestDkimKey(Domain, $"s{Math.Abs(KeyRecord.GetHashCode())}");
            Publish(key, KeyRecord);

            var organization          = Marker();
            var (reply, client)       = await SendAsIsAsync(key.Sign(Mail(GzipPart(Gzip(Json(organization))))));
            await using var _client   = client;

            Assert.That(reply.Code, Is.EqualTo(250), Explain(client));
            Assert.That(await IngestedAsync(organization) ?? "no report read", Does.Contain(": 5326 successful, 303 failed session(s)"), Explain(client));

        }

        #endregion

        #region I-10, I-11: the form of the report and of its part

        private static TlsRptReceivedReport? Read(String Mail)
        {

            var directory = Directory.CreateTempSubdirectory("tlsrpt-received-").FullName;

            try
            {
                return new TlsRptIngestor(directory, new CapturingLogger()).Ingest(EMailMessage.Parse(Mail));
            }
            finally
            {
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }

        [TestCase("\"*.mail.company-y.example\"")]
        [TestCase("[\"*.mail.company-y.example\"]")]
        [Description("RFC 8460 §4.4: mx-host-pattern \"is provided as a JSON array of strings\" - and the example of Appendix B has \"mx-host\": \"*.mail.company-y.example\", one string, as the template of §4.4 reads, too. No requirement: who wrote a report after the example has its pattern read")]
        [Property("Finding", "I-10")]
        public void The_mx_host_of_the_example_in_Appendix_B_is_read(String MxHost)

            => Assert.That(Read(Mail(GzipPart(Gzip(Json("Company-X").Replace("\"mx-host\":[\"*.mail.company-y.example\"]", $"\"mx-host\":{MxHost}")))))?.Policies.Single().MxHosts,
                           Is.EqualTo(new[] { "*.mail.company-y.example" }));


        [TestCase("Content-Transfer-Encoding: base64",  "Content-Transfer-Encoding: base64 (gzip inside)")]
        [TestCase("boundary=\"----=_NextPart_000_024E_01CC9B0A.AFE54C00\"", "boundary=\"----=_NextPart_000_024E_01CC9B0A.AFE54C00\" (it is)")]
        [TestCase("boundary=\"----=_NextPart_000_024E_01CC9B0A.AFE54C00\"", "boundary*0=\"----=_NextPart_000_024E_\";\r\n    boundary*1=\"01CC9B0A.AFE54C00\"")]
        [Description("RFC 2045 §1: the MIME header fields \"can include RFC 822 comments, which have no semantic content and should be ignored during MIME processing\"; RFC 2231 §3: a parameter in numbered sections is one - Hermod's MimeMessage reads both")]
        [Property("Finding", "I-11")]
        public void A_report_is_read_whatever_form_its_MIME_header_fields_have(String Field, String Written)
        {

            var mail = Mail(GzipPart(Gzip(Json("Company-X"))));

            Assert.That(mail,                                         Does.Contain(Field));
            Assert.That(Read(mail.Replace(Field, Written))?.OrganizationName,  Is.EqualTo("Company-X"));

        }

        #endregion

        #region I-12: the JSON of a report

        [TestCase(":5326,",              ":5326.0,", TestName = "A TLS report is read whatever form its JSON has: a count with a fraction of zero")]
        [TestCase(":5326,",              ":5.326e3,", TestName = "A TLS report is read whatever form its JSON has: a count with an exponent")]
        [TestCase("{\"organization-name\"", "\uFEFF{\"organization-name\"", TestName = "A TLS report is read whatever form its JSON has: a byte order mark")]
        [TestCase("{\"organization-name\"", " \r\n{ \"organization-name\"", TestName = "A TLS report is read whatever form its JSON has: white space (a guard)")]
        [Description("RFC 8460 §3: a report is in the I-JSON format; §4.4: a count is \"an integer, encoded as a JSON number\"; RFC 7159 §6: number = [ minus ] int [ frac ] [ exp ] - 5326.0 and 5.326e3 are the integer 5326. §8.1: \"implementations that parse JSON texts MAY ignore the presence of a byte order mark rather than treating it as an error\" - a MAY. One number in another form lost the whole report")]
        [Property("Finding", "I-12")]
        public void A_TLS_report_is_read_whatever_form_its_JSON_has(String Text, String Written)
        {

            var json   = Json("Company-X");
            Assert.That(json, Does.Contain(Text));

            var report = Read(Mail(GzipPart(Gzip(json.Replace(Text, Written)))));

            Assert.Multiple(() => {
                Assert.That(report?.TotalSuccess,  Is.EqualTo(5326));
                Assert.That(report?.TotalFailure,  Is.EqualTo(303));
            });

        }

        #endregion

        #region Hostile reports

        [Test(Description = "RFC 2045 §6.8: \"All line breaks or other characters not found in Table 1 must be ignored by decoding software\" - a base64 report with such characters in it, left by a gateway, is the report all the same")]
        [Property("Finding", "T-24")]
        public void A_report_in_base64_with_other_characters_in_it_is_read()
        {

            var part    = GzipPart(Gzip(Json("Company-X")));
            var base64  = part[(part.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4)..];
            var report  = Read(Mail(part.Replace(base64, String.Join("!\r\n", base64.TrimEnd().Split("\r\n")) + "\r\n")));

            Assert.Multiple(() => {
                Assert.That(report?.TotalSuccess,  Is.EqualTo(5326));
                Assert.That(report?.TotalFailure,  Is.EqualTo(303));
            });

        }


        [TestCase("th-TH")]
        [TestCase("fa-IR")]
        [TestCase("ar-SA")]
        [TestCase("de-DE")]
        [TestCase("")]
        [Description("RFC 8460 §4.4: the start and the end of the range are \"formatted according to \"Internet Date/Time Format\", Section 5.6 of [RFC3339]\", a \"representation of dates and times using the Gregorian calendar\" (RFC 3339 §1) - and are read as that under every culture of the computer. The name of the file the report is kept in begins with the time it came: no RFC asks for that, but 2570, 1405 and 1448 are no years of the files beside it")]
        [Property("Finding", "T-25")]
        public void The_dates_of_a_report_are_read_under_every_culture(String Culture)
        {

            var current   = System.Globalization.CultureInfo.CurrentCulture;
            var directory = Directory.CreateTempSubdirectory("tlsrpt-received-").FullName;

            try
            {

                // Which calendar a culture has by default is up to the version of ICU: newer ones have
                // the Gregorian for ar-SA. A user may choose any of its calendars.
                var culture = new System.Globalization.CultureInfo(Culture, useUserOverride: false);
                if (Culture == "th-TH") culture.DateTimeFormat.Calendar = new System.Globalization.ThaiBuddhistCalendar();
                if (Culture == "fa-IR") culture.DateTimeFormat.Calendar = new System.Globalization.PersianCalendar();
                if (Culture == "ar-SA") culture.DateTimeFormat.Calendar = new System.Globalization.UmAlQuraCalendar();

                System.Globalization.CultureInfo.CurrentCulture = culture;

                var report = new TlsRptIngestor(directory, new CapturingLogger()).Ingest(EMailMessage.Parse(Mail(GzipPart(Gzip(Json("Company-X"))))));
                var file   = Directory.GetFiles(directory).Select(Path.GetFileName).SingleOrDefault() ?? "";

                Assert.Multiple(() => {
                    Assert.That(report?.StartDateTime?.UtcDateTime,  Is.EqualTo(new DateTime(2016, 4, 1,  0,  0,  0, DateTimeKind.Utc)));
                    Assert.That(report?.EndDateTime?.  UtcDateTime,  Is.EqualTo(new DateTime(2016, 4, 1, 23, 59, 59, DateTimeKind.Utc)));
                    Assert.That(file,                                Does.StartWith(DateTime.UtcNow.Year.ToString(System.Globalization.CultureInfo.InvariantCulture)));
                });

            }
            finally
            {
                System.Globalization.CultureInfo.CurrentCulture = current;
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }


        [Test(Description = "RFC 8460 §6.5 (application/tlsrpt+gzip): \"Security considerations related to gzip compression are discussed in RFC 6713\", RFC 6713 §4: fields \"could contain anything. Applications should treat any data with due skepticism\" - 170 KiB of mail whose report unpacks to 128 MiB is not unpacked whole, before the reply to DATA, by a server anyone may send to")]
        [Property("Finding", "I-1")]
        [CancelAfter(120_000)]
        public async Task A_gzip_bomb_is_not_unpacked_whole()
        {

            Byte[] bomb;

            using (var output = new MemoryStream())
            {
                using (var gzip = new GZipStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
                {
                    gzip.Write("{\"organization-name\":\"bomb\""u8);
                    var spaces = new Byte[1024 * 1024];
                    Array.Fill(spaces, (Byte) ' ');
                    for (var i = 0; i < 128; i++)
                        gzip.Write(spaces);
                    gzip.Write("}"u8);
                }
                bomb = output.ToArray();
            }

            var message = Mail(GzipPart(bomb));

            GC.Collect();
            var before                = GC.GetTotalAllocatedBytes(precise: true);
            var (reply, client)       = await SendAsync(message);
            await using var _client   = client;
            var used                  = GC.GetTotalAllocatedBytes(precise: true) - before;
            var kept                  = Directory.Exists(ReceivedDirectory)
                                            ? Directory.GetFiles(ReceivedDirectory, "*bomb*").Select(file => new FileInfo(file).Length).DefaultIfEmpty(0).Max()
                                            : 0;

            Assert.That(reply.Code, Is.EqualTo(250), Explain(client));
            Assert.Multiple(() => {
                Assert.That(used, Is.LessThan(128L * 1024 * 1024), $"{used / 1048576} MiB allocated for {message.Length / 1024} KiB of mail");
                Assert.That(kept, Is.LessThan(128L * 1024 * 1024), $"{kept / 1048576} MiB kept on disk");
            });

        }


        public static IEnumerable<TestCaseData> Broken()
        {
            // In lines of 1000: JSON allows a line break between any two tokens.
            yield return new TestCaseData("Content-Type: application/tlsrpt+json\r\n\r\n" +
                                          String.Concat(Enumerable.Repeat(new String('[', 1000) + "\r\n", 100)) +
                                          String.Concat(Enumerable.Repeat(new String(']', 1000) + "\r\n", 100))).
                             SetName("JSON nested 100000 deep is no report");
            yield return new TestCaseData(GzipPart(Encoding.ASCII.GetBytes("\x1F\x8B this is not gzip at all"))).
                             SetName("Broken gzip is no report");
            yield return new TestCaseData("Content-Type: application/tlsrpt+json\r\n\r\n{\"organization-name\": \r\n").
                             SetName("Truncated JSON is no report");
            yield return new TestCaseData("Content-Type: application/tlsrpt+gzip\r\nContent-Transfer-Encoding: base64\r\n\r\n!!! not base64 !!!\r\n").
                             SetName("Broken base64 is no report");
        }

        [TestCaseSource(nameof(Broken))]
        [Description("RFC 8460 §7: \"An attacker could inject malicious code into the report, exploiting any vulnerabilities in the report-handling systems of the receiving domain\" - a broken report is taken as mail, read as no report, and the session goes on")]
        [CancelAfter(30_000)]
        public async Task A_broken_report_is_no_report_and_the_session_goes_on(String ReportPart)
        {

            Int32 Refused() => Server.Log.Lines.Count(line => line.Contains("TLS-RPT ingest", StringComparison.Ordinal));

            var before                = Refused();
            var (reply, client)       = await SendAsync(Mail(ReportPart));
            await using var _client   = client;
            var rset                  = await client.CommandAsync("RSET");

            Assert.Multiple(() => {
                Assert.That(reply.Code,  Is.EqualTo(250),        Explain(client));
                Assert.That(rset.Code,   Is.EqualTo(250),        Explain(client));
                Assert.That(Refused(),   Is.GreaterThan(before), "read as no report");
            });

        }


        [Test(Description = "RFC 8460 §4.4: \"failure-details\" - a report with 20000 entries, 2 MiB of JSON gzipped into a few KiB, is read in time, every entry")]
        [CancelAfter(60_000)]
        public async Task A_report_with_20000_failure_details_is_read()
        {

            var organization = Marker();
            var details      = String.Join(",", Enumerable.Range(0, 20_000).Select(i => $"{{\"result-type\":\"certificate-expired\",\"sending-mta-ip\":\"192.0.2.{i % 250}\",\"receiving-mx-hostname\":\"mx{i}.company-y.example\",\"failed-session-count\":1}}"));
            var json         = Regex.Replace(Json(organization), @"""failure-details"":\[.*\]\}\]\}$", $"\"failure-details\":[{details}]}}]}}");
            json             = json.Replace("\"total-failure-session-count\":303", "\"total-failure-session-count\":20000");

            var (reply, client)       = await SendAsync(Mail(GzipPart(Gzip(json))));
            await using var _client   = client;

            Assert.That(reply.Code, Is.EqualTo(250), Explain(client));
            Assert.That(await IngestedAsync(organization) ?? "no report read", Does.Contain(": 5326 successful, 20000 failed session(s)"), Explain(client));
            Assert.That(Server.Log.Lines.Count(line => line.Contains("mx19999.company-y.example", StringComparison.Ordinal)), Is.EqualTo(1));

        }

        #endregion

        #region I-14: a report in binary

        private static TlsRptReceivedReport? IngestedFrom(String ReportPart, Byte[] Content)
        {

            var text       = Mail(ReportPart + "\r\n\r\n@@");
            var at         = text.IndexOf("@@", StringComparison.Ordinal);
            var directory  = Path.Combine(Path.GetTempPath(), "tlsrpt-" + Guid.NewGuid().ToString("N"));

            try
            {
                return new TlsRptIngestor(directory, new CapturingLogger()).
                           Ingest(EMailMessage.Parse([ .. Encoding.ASCII.GetBytes(text[..at]), .. Content, .. Encoding.ASCII.GetBytes(text[(at + 2)..]) ]));
            }
            finally
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, true);
            }

        }


        [Test(Description = "RFC 8460 §6.3: \"gzip is a binary encoding\", and RFC 2045 §6.2: binary data goes as Content-Transfer-Encoding: binary where the transport takes it - Hermod's server offers BINARYMIME (RFC 3030). The report part was read as UTF-8 text and back, which leaves no gzip")]
        [Category(Core.TestCategories.KnownIssue)]
        [Property("Finding", "I-14")]
        public void A_gzipped_report_in_binary_is_read()
        {

            var report = IngestedFrom("Content-Type: application/tlsrpt+gzip\r\nContent-Transfer-Encoding: binary", Gzip(Json("Company-X")));

            Assert.That(report?.TotalSuccess, Is.EqualTo(5326));

        }


        [Test(Description = "RFC 8460 §5.3, a guard for I-14: an uncompressed report in 8bit, with a name that is not US-ASCII")]
        [Property("Finding", "I-14")]
        public void A_report_in_8bit_is_read()
        {

            var report = IngestedFrom("Content-Type: application/tlsrpt+json\r\nContent-Transfer-Encoding: 8bit", Encoding.UTF8.GetBytes(Json("B\u00FCro")));

            Assert.Multiple(() => {
                Assert.That(report?.TotalSuccess,      Is.EqualTo(5326));
                Assert.That(report?.OrganizationName,  Is.EqualTo("B\u00FCro"));
            });

        }

        #endregion

    }

}
