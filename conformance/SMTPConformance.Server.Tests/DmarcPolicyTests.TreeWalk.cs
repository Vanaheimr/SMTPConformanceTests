using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 9989, which obsoletes RFC 7489 since May 2026: the record that applies to a message, and
    /// the Organizational Domain of a name, are found by a walk up the DNS (§4.10) instead of a
    /// Public Suffix List; np= (§4.7) is the policy of subdomains that do not exist, t= asks for a
    /// policy one level weaker, and pct= is gone (Appendix A.6).
    /// </summary>
    public sealed partial class DmarcPolicyTests
    {

        #region Setup

        /// <summary>
        /// A test case of the record set published, the From domain, and what comes of it: the domain
        /// whose record applies - null for none -, and what it asks for.
        /// </summary>
        private static TestCaseData Policy(String Test, String Finding, Boolean Open, String Name,
                                           (String Domain, String Record)[] Records, String From, String? PolicyDomain, DmarcDisposition Disposition)
        {

            var data = new TestCaseData(Records, From, PolicyDomain, Disposition).SetName($"{Test}: {Name}").
                                                                                  SetProperty("Finding", Finding);

            return Open ? data.SetCategory(TestCategories.KnownIssue) : data;

        }

        private static async Task Applies((String Domain, String Record)[] Records, String From, String? PolicyDomain, DmarcDisposition Disposition)
            => Applies(await Verify(Dmarc(Records), Message(From)), PolicyDomain, Disposition);

        private static void Applies(DnsVerificationResult Result, String? PolicyDomain, DmarcDisposition Disposition)
        {

            if (PolicyDomain is null)
            {
                Assert.That(Result.Dmarc, Is.EqualTo(DmarcResult.None), "no DMARC processing: " + Explain(Result));
                return;
            }

            Assert.Multiple(() => {
                Assert.That(Result.Dmarc,                      Is.EqualTo(DmarcResult.Fail),  Explain(Result));
                Assert.That(Result.DmarcDetail?.PolicyDomain,  Is.EqualTo(PolicyDomain),      Explain(Result));
                Assert.That(Result.DmarcDetail?.Disposition,   Is.EqualTo(Disposition),       Explain(Result));
            });

        }

        #endregion


        #region V-45: the record that applies is found by the DNS Tree Walk

        public static IEnumerable<TestCaseData> TreeWalks()
        {

            static TestCaseData Case(Boolean Open, String Name, (String Domain, String Record)[] Records, String From, String? PolicyDomain, DmarcDisposition Disposition)
                => Policy("A policy is found by the walk up the DNS", "V-45", Open, Name, Records, From, PolicyDomain, Disposition);

            yield return Case(true,  "the record is between the author and the registered domain",
                              [ ("dept.author.test",   "v=DMARC1; p=reject") ],
                              "news.dept.author.test",  "dept.author.test",     DmarcDisposition.Reject);

            yield return Case(true,  "two records between them, the one of fewest labels is the Organizational Domain's",
                              [ ("b.dept.author.test", "v=DMARC1; p=none"), ("dept.author.test", "v=DMARC1; p=reject") ],
                              "a.b.dept.author.test",   "dept.author.test",     DmarcDisposition.Reject);

            yield return Case(true,  "psd=n ends the walk below the registered domain",
                              [ ("dept.author.test",   "v=DMARC1; p=reject; psd=n"), (Author, "v=DMARC1; p=none") ],
                              "news.dept.author.test",  "dept.author.test",     DmarcDisposition.Reject);

            yield return Case(true,  "psd=y makes the domain below it the Organizational Domain",
                              [ ("shop.author.test",   "v=DMARC1; p=quarantine"), (Author, "v=DMARC1; p=none; sp=reject; psd=y") ],
                              "news.shop.author.test",  "shop.author.test",     DmarcDisposition.Quarantine);

            yield return Case(true,  "a public suffix has a record of its own, and nobody below it",
                              [ ("test",               "v=DMARC1; p=none; sp=reject; psd=y") ],
                              Author,                   "test",                 DmarcDisposition.Reject);

            yield return Case(true,  "two records of the author are none, and the walk goes on",
                              [ ("news.author.test",   "v=DMARC1; p=none"), ("news.author.test", "v=DMARC1; p=quarantine"), (Author, "v=DMARC1; p=reject") ],
                              "news.author.test",       Author,                 DmarcDisposition.Reject);

            yield return Case(false, "guard: the author's own record, whatever is above it",
                              [ ("news.author.test",   "v=DMARC1; p=none"), (Author, "v=DMARC1; p=reject") ],
                              "news.author.test",       "news.author.test",     DmarcDisposition.None);

            yield return Case(false, "guard: the registered domain's record",
                              [ (Author,               "v=DMARC1; p=reject") ],
                              "news.dept.author.test",  Author,                 DmarcDisposition.Reject);

            yield return Case(false, "guard: a private registry's psd=y, and nobody below it",
                              [ (Author,               "v=DMARC1; p=none; sp=reject; psd=y") ],
                              "news.shop.author.test",  Author,                 DmarcDisposition.Reject);

            yield return Case(false, "guard: two records of the registered domain are none",
                              [ (Author,               "v=DMARC1; p=reject"), (Author, "v=DMARC1; p=quarantine") ],
                              "news.author.test",       null,                   DmarcDisposition.None);

            yield return Case(false, "guard: a record of somebody else",
                              [ ("other.test",         "v=DMARC1; p=reject"), ("news.author.test", "v=DMARC1; p=reject") ],
                              Author,                   null,                   DmarcDisposition.None);

        }


        [TestCaseSource(nameof(TreeWalks))]
        [Description("RFC 9989 §4.10.1: \"If no valid DMARC Policy Record is found by the first query, then perform a DNS Tree Walk to find the Author Domain's Organizational Domain or its Public Suffix Domain\"; §4.10: \"If multiple DMARC Policy Records are returned for a single target, they are all discarded\"; §4.10.2: psd=n \"is the Organizational Domain\", psd=y - \"the domain one label below this one\", \"Otherwise, select the DMARC Policy Record found at the name with the fewest number of labels\"")]
        public Task A_policy_is_found_by_the_walk_up_the_DNS((String Domain, String Record)[] Records, String From, String? PolicyDomain, DmarcDisposition Disposition)
            => Applies(Records, From, PolicyDomain, Disposition);


        [Test(Description = "RFC 9989 §4.10: \"a shortcut is built into the process so that Author Domains with more than eight labels do not result in more than eight DNS queries\" - for thirteen labels the author's own name, then the last seven labels, and up from there")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-45")]
        public async Task A_walk_from_a_name_of_many_labels_asks_eight_times()
        {

            const String from = "a.b.c.d.e.f.g.h.i.j.mail.author.test";

            var dns     = Dmarc(("mail.author.test", "v=DMARC1; p=reject"));
            var result  = await Verify(dns, Message(from));
            var asked   = dns.Queries.Where (query => query.Type == DNSResourceRecordTypes.TXT && query.Name.StartsWith("_dmarc.")).
                                      Select(query => query.Name).
                                      Distinct();

            Assert.Multiple(() => {

                Applies(result, "mail.author.test", DmarcDisposition.Reject);

                Assert.That(asked, Is.SubsetOf(new[] { "_dmarc." + from,
                                                       "_dmarc.g.h.i.j.mail.author.test",
                                                       "_dmarc.h.i.j.mail.author.test",
                                                       "_dmarc.i.j.mail.author.test",
                                                       "_dmarc.j.mail.author.test",
                                                       "_dmarc.mail.author.test",
                                                       "_dmarc.author.test",
                                                       "_dmarc.test",
                                                       // The walk of the envelope's domain is another one.
                                                       "_dmarc.bounces.unrelated.test",
                                                       "_dmarc.unrelated.test" }));

            });

        }


        [Test(Description = "RFC 9989 §5.3.6: \"If one or more DNS queries required to perform DMARC validation on the message do not complete due to temporary or permanent DNS errors, the message cannot be considered to pass or fail the DMARC mechanism check. In such cases, the Domain Owner Assessment Policy cannot be applied to the message\" - the record between the author and the registered domain cannot be read: it may be the one that applies")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-45")]
        public async Task A_DNS_error_on_the_way_up_applies_no_policy()
        {

            var dns = Dmarc((Author, "v=DMARC1; p=reject"));
            dns.Fail("_dmarc.dept." + Author, DNSResourceRecordTypes.TXT);

            var result = await Verify(dns, Message("news.dept." + Author));

            Assert.Multiple(() => {
                Assert.That(result.Dmarc,                     Is.Not.EqualTo(DmarcResult.Fail),         Explain(result));
                Assert.That(result.DmarcDetail?.Disposition,  Is.Not.EqualTo(DmarcDisposition.Reject),  Explain(result));
            });

        }

        #endregion

        #region V-46: two names are aligned by the Organizational Domains the walk finds

        public static IEnumerable<TestCaseData> Alignments()
        {

            static TestCaseData Case(Boolean Open, String Name, Boolean Aligned, String From, String Signer, params (String Domain, String Record)[] Records)
            {

                var data = new TestCaseData(Records, From, Signer, Aligned).SetName($"Names are aligned by the Organizational Domains the walk finds: {Name}").
                                                                            SetProperty("Finding", "V-46");

                return Open ? data.SetCategory(TestCategories.KnownIssue) : data;

            }

            yield return Case(true,  "two customers of a registry with psd=y are not",                     false, "one.author.test",       "two.author.test",
                              ("one.author.test", "v=DMARC1; p=reject"), (Author, "v=DMARC1; p=none; psd=y"));

            yield return Case(true,  "a department with psd=n and its parent are not",                     false, "dept.author.test",      Author,
                              ("dept.author.test", "v=DMARC1; p=reject; psd=n"), (Author, "v=DMARC1; p=none"));

            yield return Case(true,  "a parent and the signature of a department with psd=n are not",      false, Author,                  "dept.author.test",
                              ("dept.author.test", "v=DMARC1; p=reject; psd=n"), (Author, "v=DMARC1; p=reject"));

            yield return Case(true,  "a name with the only record, and its parent without one, are not",   false, "dept.author.test",      Author,
                              ("dept.author.test", "v=DMARC1; p=reject"));

            yield return Case(false, "guard: two names below one record are",                              true,  "news.author.test",      "mail.author.test",
                              (Author, "v=DMARC1; p=reject"));

            yield return Case(false, "guard: a name with its own record and its parent's are",             true,  "news.author.test",      Author,
                              ("news.author.test", "v=DMARC1; p=reject"), (Author, "v=DMARC1; p=none"));

            yield return Case(false, "guard: two names below a department with psd=n are",                 true,  "a.dept.author.test",    "b.dept.author.test",
                              ("dept.author.test", "v=DMARC1; p=reject; psd=n"), (Author, "v=DMARC1; p=reject"));

            yield return Case(false, "guard: a name and itself are, psd=n or not",                         true,  "dept.author.test",      "dept.author.test",
                              ("dept.author.test", "v=DMARC1; p=reject; psd=n"));

            yield return Case(false, "guard: a registry with psd=y and itself are",                        true,  Author,                  Author,
                              (Author, "v=DMARC1; p=reject; psd=y"));

            yield return Case(false, "guard: two names of two registered domains are not",                 false, Author,                  "other.test",
                              (Author, "v=DMARC1; p=reject"), ("other.test", "v=DMARC1; p=reject"));

        }


        [TestCaseSource(nameof(Alignments))]
        [Description("RFC 9989 §4.10.2: an Authenticated Identifier and an Author Domain are in relaxed alignment when \"they have either the same Organizational Domain\"; psd=n: \"this is the Organizational Domain\"; psd=y, unless the walk started there: \"the domain one label below this one in the DNS hierarchy\"; \"If this process does not determine the Organizational Domain, then the initial target domain is the Organizational Domain\" - the message is signed by the domain named, and passes DMARC by that signature or not at all")]
        public async Task Names_are_aligned_by_the_Organizational_Domains_the_walk_finds((String Domain, String Record)[] Records, String From, String Signer, Boolean Aligned)
        {

            using var key = new TestDkimKey(Signer);

            var dns = Dmarc(Records);
            dns.Answer(key.RecordName, DNSResourceRecordTypes.TXT, key.Record());

            var result = await Verify(dns, key.Sign(Message(From)));

            Assert.That(result.Dkim, Is.EqualTo(DkimResult.Pass), "the signature itself holds " + Explain(result));

            Assert.Multiple(() => {
                Assert.That(result.Dmarc,                     Is.EqualTo(Aligned ? DmarcResult.Pass : DmarcResult.Fail),  Explain(result));
                Assert.That(result.DmarcDetail?.DkimAligned,  Is.EqualTo(Aligned),                                        Explain(result));
            });

        }


        [Test(Description = "RFC 9989 §4.10.2, of \"The SPF-Authenticated Identifier if there is an SPF \"pass\" result\" - a customer of a registry with psd=y passes SPF for its own domain, and not DMARC for another customer's")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-46")]
        public async Task An_SPF_pass_of_one_customer_is_none_for_another_one()
        {

            var dns = Dmarc(("one.author.test", "v=DMARC1; p=reject"), (Author, "v=DMARC1; p=none; psd=y"));
            dns.Answer("two." + Author, DNSResourceRecordTypes.TXT, Txt("two." + Author, "v=spf1 ip4:192.0.2.25 -all"));

            var result = await Verify(dns, Message("one." + Author), MailFrom: "bounce@two." + Author);

            Assert.That(result.Spf, Is.EqualTo(SPFResult.Pass), Explain(result));

            Assert.Multiple(() => {
                Assert.That(result.Dmarc,                    Is.EqualTo(DmarcResult.Fail),  Explain(result));
                Assert.That(result.DmarcDetail?.SpfAligned,  Is.False,                      Explain(result));
            });

        }

        #endregion

        #region V-47: np=, the policy of a subdomain that does not exist

        public static IEnumerable<TestCaseData> NonExistentSubdomains()
        {

            static TestCaseData Case(Boolean Open, String Name, Boolean Exists, String Record, DmarcDisposition? Disposition)
            {

                var data = new TestCaseData(Record, Exists, Disposition).SetName($"np= is the policy of a subdomain that does not exist: {Name}").
                                                                         SetProperty("Finding", "V-47");

                return Open ? data.SetCategory(TestCategories.KnownIssue) : data;

            }

            yield return Case(true,  "np=reject under p=none",                        false, "v=DMARC1; p=none; np=reject",                                DmarcDisposition.Reject);
            yield return Case(true,  "np=reject beside sp=none",                      false, "v=DMARC1; p=quarantine; sp=none; np=reject",                 DmarcDisposition.Reject);
            yield return Case(true,  "np=none beside sp=reject",                      false, "v=DMARC1; p=reject; sp=reject; np=none",                     DmarcDisposition.None);
            yield return Case(true,  "an np= that is no policy, with a rua=",         false, "v=DMARC1; p=reject; np=bogus; rua=mailto:dmarc@author.test", DmarcDisposition.None);
            yield return Case(true,  "an np= that is no policy, without a rua=",      false, "v=DMARC1; p=reject; np=bogus",                               null);

            yield return Case(false, "guard: a subdomain that exists has sp=",        true,  "v=DMARC1; p=none; sp=quarantine; np=reject",                 DmarcDisposition.Quarantine);
            yield return Case(false, "guard: a subdomain that exists, without sp=",   true,  "v=DMARC1; p=none; np=reject",                                DmarcDisposition.None);
            yield return Case(false, "guard: without np= it is sp=",                  false, "v=DMARC1; p=none; sp=reject",                                DmarcDisposition.Reject);
            yield return Case(false, "guard: without np= and sp= it is p=",           false, "v=DMARC1; p=quarantine",                                     DmarcDisposition.Quarantine);

        }


        [TestCaseSource(nameof(NonExistentSubdomains))]
        [Description("RFC 9989 §4.10.1: \"the Domain Owner Assessment Policy is taken from the \"sp\" tag (if any) if the Author Domain exists or the \"np\" tag (if any) if the Author Domain does not exist\"; §3.2.13: it does not when \"the response code received for a query for a domain name is NXDOMAIN\"; §4.10.1, of an np that is not valid: with a valid rua \"the Mail Receiver MUST act as if a record containing \"p=none\" was retrieved\", otherwise it \"applies no DMARC processing to this message\"")]
        public async Task Np_is_the_policy_of_a_subdomain_that_does_not_exist(String Record, Boolean Exists, DmarcDisposition? Disposition)
        {

            const String from = "ghost." + Author;

            var dns = Dmarc((Author, Record));

            foreach (var type in new[] { DNSResourceRecordTypes.A,   DNSResourceRecordTypes.AAAA, DNSResourceRecordTypes.MX,
                                         DNSResourceRecordTypes.TXT, DNSResourceRecordTypes.NS,   DNSResourceRecordTypes.SOA })
            {

                if (Exists)
                    dns.Answer(from, type);                                // NOERROR and no such record: the name is there.

                else
                {
                    dns.Fail(from,              type, DNSResponseCodes.NameError);
                    dns.Fail("_dmarc." + from,  type, DNSResponseCodes.NameError);
                }

            }

            Applies(await Verify(dns, Message(from)), Disposition is null ? null : Author, Disposition ?? DmarcDisposition.None);

        }


        [Test(Description = "RFC 9989 §4.7, np: \"It applies only to non-existent subdomains of the Organizational Domain queried and not to either existing subdomains or the domain itself\" - a guard for V-47")]
        [Property("Finding", "V-47")]
        public Task Np_is_not_the_policy_of_the_domain_itself()
            => Applies([ (Author, "v=DMARC1; p=quarantine; np=reject") ], Author, Author, DmarcDisposition.Quarantine);

        #endregion

        #region V-48: t=y, the policy one level weaker

        public static IEnumerable<TestCaseData> TestModes()
        {

            static TestCaseData Case(Boolean Open, String Record, String From, DmarcDisposition Disposition)
                => Policy("t=y asks for the policy one level below", "V-48", Open, $"{Record} ({From})", [ (Author, "v=DMARC1; " + Record) ], From, Author, Disposition);

            yield return Case(true,  "p=reject; t=y",               Author,                DmarcDisposition.Quarantine);
            yield return Case(true,  "p=quarantine; t=y",           Author,                DmarcDisposition.None);
            yield return Case(true,  "p=none; sp=reject; t=y",      "news." + Author,      DmarcDisposition.Quarantine);

            yield return Case(false, "p=none; t=y",                 Author,                DmarcDisposition.None);
            yield return Case(false, "p=reject; t=n",               Author,                DmarcDisposition.Reject);
            yield return Case(false, "p=reject; t=maybe",           Author,                DmarcDisposition.Reject);
            yield return Case(false, "p=reject",                    Author,                DmarcDisposition.Reject);

        }


        [TestCaseSource(nameof(TestModes))]
        [Description("RFC 9989 §4.7, t: \"if the policy is \"quarantine\" and the value of the \"t\" tag is \"y\", a policy of \"none\" will be applied to failing messages; if the policy is \"reject\" and the value of the \"t\" tag is \"y\", a policy of \"quarantine\" will be applied to failing messages\"; §4.8: dmarc-yorn = \"y\" / \"n\", and \"Syntax errors in the remainder of the record MUST be discarded in favor of default values (if any)\" - the default is n")]
        public Task T_y_asks_for_the_policy_one_level_below((String Domain, String Record)[] Records, String From, String? PolicyDomain, DmarcDisposition Disposition)
            => Applies(Records, From, PolicyDomain, Disposition);

        #endregion

        #region V-49: pct= is gone

        public static IEnumerable<TestCaseData> Percentages()
        {

            static TestCaseData Case(Boolean Open, String Record, DmarcDisposition Disposition)
                => Policy("A pct= takes no message out of the policy", "V-49", Open, Record, [ (Author, "v=DMARC1; " + Record) ], Author, Author, Disposition);

            yield return Case(true,  "p=reject; pct=0",         DmarcDisposition.Reject);
            yield return Case(true,  "p=quarantine; pct=0",     DmarcDisposition.Quarantine);

            yield return Case(false, "p=reject; pct=100",       DmarcDisposition.Reject);

        }


        [TestCaseSource(nameof(Percentages))]
        [Description("RFC 9989 §9.3 has pct as \"historic\", Appendix C.5.2 among the \"Tags Removed\"; §4.7: \"unknown tags MUST be ignored\", and of the policy without t=y: \"The default is a request to apply the Domain Owner Assessment Policy as specified to any message that produces a DMARC \"fail\" result\"")]
        public Task A_pct_takes_no_message_out_of_the_policy((String Domain, String Record)[] Records, String From, String? PolicyDomain, DmarcDisposition Disposition)
            => Applies(Records, From, PolicyDomain, Disposition);

        #endregion

    }

}
