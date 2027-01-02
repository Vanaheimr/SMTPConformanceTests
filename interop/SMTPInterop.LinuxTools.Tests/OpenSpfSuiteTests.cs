using System.Text.Json;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPInterop.LinuxTools.Tests
{

    /// <summary>
    /// The test suite of the OpenSPF project for RFC 7208 - zones, sessions and the results they have to have,
    /// written by the authors of several SPF implementations - against Hermod's evaluation of SPF.
    /// </summary>
    /// <remarks>
    /// The suite is not in this repository: it is read from where Debian's python3-spf package puts it.
    /// </remarks>
    [TestFixture]
    [Category(TestCategories.Wsl)]
    public sealed class OpenSpfSuiteTests
    {

        #region The suite

        private const String SuiteFile = "/usr/share/doc/python3-spf/rfc7208-tests.yml.gz";

        private sealed record Case(String Name, String Helo, System.Net.IPAddress Client, String MailFrom, String[] Results, JsonElement Zone);

        private static readonly Lazy<IReadOnlyList<Case>> cases = new (() => {

            TestEnvironment.RequireWsl("python3");

            var path = Path.Combine(Path.GetTempPath(), $"smtp-interop-{Guid.NewGuid():N}.py");

            File.WriteAllText(path, $$"""
                import gzip, json, sys
                try:
                    import yaml
                    text = gzip.open('{{SuiteFile}}', 'rt', encoding='utf-8').read()
                except (ImportError, FileNotFoundError) as missing:
                    print(missing, file=sys.stderr)
                    sys.exit(77)
                out = []
                for scenario in yaml.safe_load_all(text):
                    if not scenario:
                        continue
                    zone = {}
                    for name, records in scenario['zonedata'].items():
                        zone[str(name)] = [[record, None] if isinstance(record, str) else list(record.items())[0] for record in records]
                    for name, test in scenario['tests'].items():
                        result = test['result']
                        out.append(dict(name=f"{scenario['description']}: {name}", helo=test['helo'], host=test['host'], mailfrom=test['mailfrom'],
                                        results=result if isinstance(result, list) else [result], zone=zone))
                print(json.dumps(out, default=str))
                """.Replace("\r\n", "\n"));

            try
            {

                // -I: without it Python searches the folder of the script, which is the one for temporary files, at every import.
                var read = Wsl.Run($"python3 -I '{Wsl.ToWslPath(path)}'", TimeSpan.FromSeconds(60));

                if (read.ExitCode == 77)
                    Assert.Ignore($"The OpenSPF suite, or PyYAML to read it, is not there - skipping. apt-get install -y python3-spf python3-yaml\n{read.StdErr}");

                Assert.That(read.Success, Is.True, read.ToString());

                return [ .. JsonDocument.Parse(read.StdOut).RootElement.EnumerateArray().Select(test => new Case(
                                test.GetProperty("name").    GetString()!,
                                test.GetProperty("helo").    GetString()!,
                                System.Net.IPAddress.Parse(test.GetProperty("host").GetString()!),
                                test.GetProperty("mailfrom").GetString()!,
                                [ .. test.GetProperty("results").EnumerateArray().Select(result => result.GetString()!) ],
                                test.GetProperty("zone"))) ];

            }
            finally
            {
                File.Delete(path);
            }

        });


        /// <summary>
        /// A DNS with the zone of a scenario. As the suite wants it, a record of the type SPF stands for a TXT
        /// record as well, unless the name has TXT records of its own or says "TXT: NONE", and a name with
        /// TIMEOUT answers nothing but what is written beside it.
        /// </summary>
        private static StubDnsClient DnsOf(JsonElement Zone)
        {

            var dns = new StubDnsClient();
            var ttl = TimeSpan.FromHours(1);

            static String Text(JsonElement Value)
                => Value.ValueKind == JsonValueKind.Array
                       ? String.Concat(Value.EnumerateArray().Select(part => part.GetString()))
                       : Value.GetString()!;

            var names = Zone.EnumerateObject().ToDictionary(name => name.Name.TrimEnd('.').ToLowerInvariant(),
                                                            name => name.Value.EnumerateArray().Select(record => (Type: record[0].GetString()!, Value: record[1])).ToList());

            // An MX record here names its host by a DomainName, which holds no name like "foo:bar/baz.example.com":
            // the host has another name then, with the same addresses.
            static String HostOf(String Name)
                => Name.Length == 0
                       ? "."
                       : DomainName.TryParseLenient(Name, out _, out _)
                             ? Name
                             : "host-of-another-name.example.com";

            foreach (var name in names.Keys.Where(name => HostOf(name) != name).ToArray())
                names.Add(HostOf(name), names[name]);

            foreach (var name in names.Keys)
            {

                // The records of a name that is an alias are those of the name it leads to; one that leads
                // round in a circle leads to none.
                var at = name;
                for (var hop = 0; hop < 10 && names.TryGetValue(at, out var aliases) && aliases.Any(record => record.Type == "CNAME"); hop++)
                    at = Text(aliases.First(record => record.Type == "CNAME").Value).TrimEnd('.').ToLowerInvariant();

                if (!names.TryGetValue(at, out var records))
                    continue;

                if (records.Any(record => record.Type == "CNAME"))
                {
                    foreach (var type in new[] { DNSResourceRecordTypes.TXT, DNSResourceRecordTypes.A, DNSResourceRecordTypes.AAAA, DNSResourceRecordTypes.MX })
                        dns.Fail(name, type);
                    continue;
                }

                var texts = records.Any(record => record.Type == "TXT")
                                ? records.Where(record => record.Type == "TXT" && Text(record.Value) != "NONE").Select(record => Text(record.Value)).ToArray()
                                : records.Where(record => record.Type == "SPF").                                Select(record => Text(record.Value)).ToArray();

                IDNSResourceRecord[] Of(String Type, Func<JsonElement, IDNSResourceRecord> Make)
                    => [ .. records.Where(record => record.Type == Type).Select(record => Make(record.Value)) ];

                void Say(DNSResourceRecordTypes Type, IDNSResourceRecord[] Records, Boolean IsSaid)
                {
                    if (Records.Length == 0 && !IsSaid && records.Any(record => record.Type == "TIMEOUT"))
                        dns.Throw(name, Type);
                    else
                        dns.Answer(name, Type, Records);
                }

                // The names of the suite are not all ones a DomainName is made of, and nobody asks a record for its owner.
                var owner = DomainName.ParseLenient("owner.example.com");

                Say(DNSResourceRecordTypes.TXT,  [ .. texts.Select(text => new TXT(DNSServiceName.Parse("owner.example.com"), DNSQueryClasses.IN, ttl, text)) ],
                                                 IsSaid: texts.Length > 0);
                Say(DNSResourceRecordTypes.A,    Of("A",    value => new A   (owner, DNSQueryClasses.IN, ttl, IPv4Address.Parse(Text(value)))),     false);
                Say(DNSResourceRecordTypes.AAAA, Of("AAAA", value => new AAAA(owner, DNSQueryClasses.IN, ttl, IPv6Address.Parse(Text(value)))),     false);
                Say(DNSResourceRecordTypes.PTR,  Of("PTR",  value => new PTR (owner, DNSQueryClasses.IN, ttl, DNSServiceName.Parse(Text(value)))),  false);
                Say(DNSResourceRecordTypes.MX,   Of("MX",   value => new MX  (owner, DNSQueryClasses.IN, ttl, (UInt16) value[0].GetInt32(),
                                                                             DomainName.ParseLenient(HostOf(value[1].GetString()!)))), false);

            }

            return dns;

        }


        private static async Task<String?> Disagreement(Case Test)
        {

            var domain  = Test.MailFrom.Length > 0
                              ? Test.MailFrom[(Test.MailFrom.LastIndexOf('@') + 1)..]
                              : Test.Helo;

            var result  = await new DNSVerifier(DnsOf(Test.Zone), new CapturingLogger()).
                                    VerifyAsync(domain, Test.Client, Test.MailFrom, Test.Helo,
                                                EMailMessage.Parse("From: <author@example.org>\r\n\r\nHello\r\n"),
                                                checkDkim:  false,
                                                checkDmarc: false);

            var spf     = result.Spf.ToString().ToLowerInvariant();

            return Test.Results.Contains(spf)
                       ? null
                       : $"{Test.Name}: {spf}, where the suite has {String.Join(" or ", Test.Results)}";

        }

        #endregion

        #region The results

        // Those a name with a slash decides - FINDINGS.md, V-54.
        private static readonly String[] NamesWithASlash = [
                                                               "A mechanism syntax: a-colon-domain",
                                                               "A mechanism syntax: a-colon-domain-ip4mapped",
                                                               "MX mechanism syntax: mx-colon-domain",
                                                               "MX mechanism syntax: mx-colon-domain-ip4mapped"
                                                           ];

        private static async Task HaveTheResultOfTheSuite(Int32 AtLeast, Func<Case, Boolean> Which)
        {

            var tests          = cases.Value.Where(Which).ToArray();
            var disagreements  = new List<String>();

            foreach (var test in tests)
                if (await Disagreement(test) is { } disagreement)
                    disagreements.Add(disagreement);

            Assert.Multiple(() => {
                Assert.That(tests,          Has.Length.GreaterThanOrEqualTo(AtLeast), "the cases of the suite");
                Assert.That(disagreements,  Is.Empty);
            });

        }


        [Test(Description = "RFC 7208: every case of the OpenSPF suite, release 2014.04, has a result the suite allows")]
        public Task Every_case_of_the_OpenSPF_suite_has_the_result_of_the_suite()
            => HaveTheResultOfTheSuite(199, test => !NamesWithASlash.Contains(test.Name));


        [Test(Description = "RFC 7208 §5.3, §5.4, §7.1: a:foo:bar/baz.example.com and mx:foo:bar/baz.example.com name a domain, and no prefix length")]
        [Property("Finding", "V-54")]
        public Task A_name_with_a_slash_has_the_result_of_the_suite()
            => HaveTheResultOfTheSuite(4, test => NamesWithASlash.Contains(test.Name));

        #endregion

    }

}
