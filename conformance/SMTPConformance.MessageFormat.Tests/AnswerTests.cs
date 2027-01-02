using System.Text;
using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

using SMTPConformance.Core;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// What an answer takes from the message it answers, and the list it came through: RFC 5322
    /// §3.6.5 the subject of a reply, RFC 2369 §2 and §3.4 List-Post - read by
    /// <see cref="MailReplies"/>, written by the older <see cref="TextEMailBuilder"/> - and RFC
    /// 6068 §2 the mailto URL it names the list by.
    /// </summary>
    [TestFixture]
    public sealed class AnswerTests
    {

        private static MimeMessage WithListPost(String ListPost)
            => MimeMessage.Parse(Encoding.UTF8.GetBytes($"From: author@example.org\r\nTo: list@example.org\r\nList-Post: {ListPost}\r\nSubject: A post\r\n\r\nText.\r\n"));


        #region E-22: one "Re: " in the subject of a reply

        private static IEnumerable<TestCaseData> SubjectsWithAListTag()
        {

            TestCaseData Case(String Subject)
                => new TestCaseData(Subject).SetName($"The subject of a reply has one Re: - \"{Subject}\"")
                                            .SetProperty("Finding", "E-22");

            yield return Case("[dev] Re: Hello");
            yield return Case("Re: [dev] Re: Hello");

        }

        [TestCaseSource(nameof(SubjectsWithAListTag))]
        [Description("RFC 5322 §3.6.5: the subject of a reply \"MAY start with the string \"Re: \" (an abbreviation of the Latin \"in re\", meaning \"in the matter of\") followed by the contents of the \"Subject:\" field body of the original message. If this is done, only one instance of the literal string \"Re: \" ought to be used\" - a list's tag before the subject notwithstanding")]
        public void The_subject_of_a_reply_has_one_Re(String Subject)
        {

            var reply = MailReplies.ReplySubject(Subject);

            Assert.Multiple(() => {
                Assert.That(Regex.Matches(reply, @"(?<![A-Za-z])re\s*:", RegexOptions.IgnoreCase).Count,  Is.EqualTo(1), reply);
                Assert.That(reply,                                                                         Does.Contain("[dev]").And.EndsWith("Hello"));
            });

        }

        [TestCase("[dev] Hello",   "Re: [dev] Hello", TestName = "The subject of a reply to a list's post: Re: before the tag")]
        [TestCase("Re: Re: Hello", "Re: Hello",       TestName = "The subject of a reply to a reply: one Re:")]
        [Description("RFC 5322 §3.6.5: one \"Re: \", followed by the subject of the original - a guard for E-22")]
        public void The_subject_of_a_reply_is_Re_and_the_original(String Subject, String Reply)

            => Assert.That(MailReplies.ReplySubject(Subject), Is.EqualTo(Reply));

        #endregion

        #region E-97: the subject of a reply to a subject of many Re:

        [TestCase("Re: ",     300_000,  Category = TestCategories.KnownIssue)]
        [TestCase("[dev] ",   300_000,  Category = TestCategories.KnownIssue)]
        [TestCase("Re: ",     300)]
        [TestCase("[dev] ",   300)]
        [Description("RFC 5322 §3.6.5: \"only one instance of the literal string \"Re: \" ought to be used\" - whoever wrote the message wrote its subject, too, and a field may be of any number of lines (§2.2.3). No RFC says how long it may take to take the \"Re: \" off; but it is done once for each, and not with the square of their number")]
        [Property("Finding", "E-97")]
        public void The_subject_of_a_reply_to_many_Re_is_made_in_time(String Prefix, Int32 Characters)
        {

            var subject  = String.Concat(Enumerable.Repeat(Prefix, Characters / Prefix.Length)) + "Hello";
            var clock    = System.Diagnostics.Stopwatch.StartNew();
            var reply    = MailReplies.ReplySubject(subject);

            Assert.Multiple(() => {
                Assert.That(reply,          Is.EqualTo(Prefix == "Re: " ? "Re: Hello" : "Re: [dev] Hello"));
                Assert.That(clock.Elapsed,  Is.LessThan(TimeSpan.FromSeconds(1)), $"a subject of {subject.Length} characters");
            });

        }

        #endregion

        #region E-23 and E-24: the list a post goes to (List-Post)

        private static IEnumerable<TestCaseData> ListPostsWithWhiteSpace()
        {

            TestCaseData Case(String Name, String ListPost)
                => new TestCaseData(ListPost).SetName($"White space inside the angle brackets of List-Post is ignored: {Name}")
                                             .SetProperty("Finding", "E-23");

            yield return Case("folded inside the URL", "<mailto:list@\r\n example.org>");
            yield return Case("around the URL",        "< mailto:list@example.org >");

        }

        [TestCaseSource(nameof(ListPostsWithWhiteSpace))]
        [Description("RFC 2369 §2: \"The contents of the list header fields mostly consist of angle-bracket ('<', '>') enclosed URLs, with internal whitespace being ignored. MTAs MUST NOT insert whitespace within the brackets, but client applications should treat any whitespace, that might be inserted by poorly behaved MTAs, as characters to ignore\"")]
        public void White_space_inside_the_angle_brackets_of_List_Post_is_ignored(String ListPost)

            => Assert.That(MailReplies.ListPost(WithListPost(ListPost)), Is.EqualTo("list@example.org"));

        private static IEnumerable<TestCaseData> ListPostsWithWhatIsToBeIgnored()
        {

            TestCaseData Case(String Name, String ListPost, String? Address)
                => new TestCaseData(ListPost, Address).SetName($"List-Post is read as RFC 2369 says: {Name}")
                                                      .SetProperty("Finding", "E-24");

            yield return Case("a URL in a comment before the field's is none",           "(not <mailto:wrong@example.org>) <mailto:list@example.org>",       "list@example.org");
            yield return Case("a URL after another and no comma is ignored",             "<https://example.org/post> (moderated) <mailto:other@example.org>", null);
            yield return Case("a URL after a sub-item that is no URL is ignored",        "<https://example.org/post>, by mail: <mailto:other@example.org>",   null);

        }

        [TestCaseSource(nameof(ListPostsWithWhatIsToBeIgnored))]
        [Description("RFC 2369 §2: \"client applications MUST follow the following guidelines\": 1. a field that, \"following any leading whitespace, including comments\", begins with no '<' SHOULD be ignored; 2. \"Any characters following an angle bracket enclosed URL SHOULD be ignored, unless a comma is the first non-whitespace/comment character after the closing angle bracket\"; 3. \"If a sub-item (comma-separated item) within the field is not an angle-bracket enclosed URL, the remainder of the field (the current, and all subsequent, sub-items) SHOULD be ignored\"")]
        public void List_Post_is_read_as_RFC_2369_says(String ListPost, String? Address)

            => Assert.That(MailReplies.ListPost(WithListPost(ListPost)), Is.EqualTo(Address));

        [TestCase("<mailto:list@example.org>",                             "list@example.org", TestName = "List-Post: a mailto URL")]
        [TestCase("<https://example.org/post>,\r\n <mailto:list@example.org>", "list@example.org", TestName = "List-Post: a mailto URL after another, a comma between")]
        [TestCase("<mailto:list@example.org> (moderated)",                 "list@example.org", TestName = "List-Post: a comment after the URL")]
        [TestCase("NO (posting not allowed on this list)",                 null,               TestName = "List-Post: NO")]
        [Description("RFC 2369 §2, §3.4: List-Post's mailto URL, alternatives separated by commas, \"NO\" for a list that takes no posts - a guard for E-23 and E-24")]
        public void List_Post_names_the_list_its_mailto_URL_names(String ListPost, String? Address)

            => Assert.That(MailReplies.ListPost(WithListPost(ListPost)), Is.EqualTo(Address));

        #endregion

        #region E-25: the List-Post the older builder writes

        private static String ListPostWritten(String Address)
        {

            var builder = new TextEMailBuilder {
                              From     = EMailAddress.Parse("Mary Smith <mary@example.net>"),
                              Subject  = "A post",
                              Text     = "Hello.\r\n"
                          };

            builder.To       = EMailAddressListBuilder.Create(EMailAddress.Parse("John Doe <john@example.org>")!);
            builder.ListPost = SimpleEMailAddress.Parse(Address);

            var message = String.Join("\r\n", ((EMail) builder).ToText(false));

            return MessageGrammar.Value(message, "List-Post")!;

        }

        private static IEnumerable<TestCaseData> AddressesToBeEncoded()
        {

            TestCaseData Case(String Name, String Address)
                => new TestCaseData(Address).SetName($"List-Post names the list's address: {Name}")
                                            .SetProperty("Finding", "E-25");

            yield return Case("a slash in it",           "dev/announce@lists.example.org");
            yield return Case("a question mark in it",   "dev?announce@lists.example.org");
            yield return Case("a number sign in it",     "list#1@lists.example.org");
            yield return Case("a percent sign in it",    "list%1@lists.example.org");

        }

        [TestCaseSource(nameof(AddressesToBeEncoded))]
        [Description("RFC 2369 §2: the list header fields hold URLs; RFC 6068 §2: \"A number of characters that can appear in <addr-spec> MUST be percent-encoded: these are the characters that cannot appear in a URI according to [STD66] as well as \"%\" (because it is used for percent-encoding) and all the characters in gen-delims except \"@\" and \":\" (i.e., \"/\", \"?\", \"#\", \"[\", and \"]\")\" - a \"?\" begins the header fields, a \"#\" a fragment")]
        public void List_Post_names_the_lists_address(String Address)
        {

            var value = ListPostWritten(Address);
            var match = Regex.Match(value, @"^<mailto:([^>]*)>$");

            Assert.Multiple(() => {
                Assert.That(match.Success,                                                       Is.True, value);
                Assert.That(match.Groups[1].Value,                                               Does.Not.Match(@"[/?#\[\]]|%(?![0-9A-Fa-f]{2})"), value);
                Assert.That(Uri.UnescapeDataString(match.Groups[1].Value),                       Is.EqualTo(Address), value);
            });

        }

        [Test(Description = "RFC 2369 §3.4, RFC 6068 §2: List-Post: <mailto:list@...> for an address with nothing to encode - a guard for E-25")]
        public void List_Post_of_an_address_of_the_usual_kind()

            => Assert.That(ListPostWritten("dev-announce@lists.example.org"), Is.EqualTo("<mailto:dev-announce@lists.example.org>"));

        #endregion

        #region E-44: a list whose domain is internationalized

        [TestCase("<mailto:list@b%C3%BCcher.test>")]
        [TestCase("<mailto:list@xn--bcher-kva.test>")]
        [Description("RFC 6068 §2, of an internationalized domain in a mailto URI: \"When the internationalized domain name is used to compose a message, the name MUST be transformed to the Internationalizing Domain Names in Applications (IDNA) encoding [RFC5891] where appropriate\" - and §6.3 has the message: \"To: user@xn--99zt52a.example.org\". An answer to the list goes to its domain in A-labels")]
        [Property("Finding", "E-44")]
        public void An_answer_to_a_list_goes_to_its_domain_in_A_labels(String ListPost)

            => Assert.That(Addresses(MailReplies.Addressing(WithListPost(ListPost), ReplyKind.List, [ "me@example.net" ]).To),
                           Is.EqualTo(new[] { "list@xn--bcher-kva.test" }));


        [TestCase("list@b\u00FCcher.test")]
        [TestCase("list@xn--bcher-kva.test")]
        [Description("RFC 6068 §2: \"URI producers SHOULD provide these domain names in the IDNA encoding, rather than percent-encoded, if they wish to maximize interoperability with legacy 'mailto' URI interpreters\" - a SHOULD; the List-Post every reader of the list's mail has to understand")]
        [Property("Finding", "E-44")]
        public void List_Post_is_written_with_its_domain_in_A_labels(String Address)

            => Assert.That(ListPostWritten(Address), Is.EqualTo("<mailto:list@xn--bcher-kva.test>"));

        #endregion

        #region E-41: whom an answer goes to - local-parts that differ in case

        private static MimeMessage Original(String Header)
            => MimeMessage.Parse(Encoding.UTF8.GetBytes($"{Header}Subject: A question\r\n\r\nText.\r\n"));

        private static String[] Addresses(IEnumerable<MailboxAddress> Mailboxes)
            => [.. Mailboxes.Select(mailbox => mailbox.Address)];


        public static IEnumerable<TestCaseData> AnswersToMailboxesThatDifferInCase()
        {

            yield return new TestCaseData("From: carol@example.org\r\nTo: Smith@example.org, smith@example.org\r\n",
                                          ReplyKind.All, new[] { "me@example.net" },
                                          new[] { "carol@example.org", "Smith@example.org", "smith@example.org" }, Array.Empty<String>()).
                             SetName("A reply to all goes to both of two recipients in To whose local-parts differ in case alone").
                             SetProperty("Finding", "E-41");

            yield return new TestCaseData("From: carol@example.org\r\nTo: me@example.net\r\nCc: Smith@example.org, smith@example.org\r\n",
                                          ReplyKind.All, new[] { "me@example.net" },
                                          new[] { "carol@example.org" }, new[] { "Smith@example.org", "smith@example.org" }).
                             SetName("A reply to all goes to both of two recipients in Cc whose local-parts differ in case alone").
                             SetProperty("Finding", "E-41");

            yield return new TestCaseData("From: Alice@example.org\r\nTo: bob@example.org\r\n",
                                          ReplyKind.Sender, new[] { "alice@example.org" },
                                          new[] { "Alice@example.org" }, Array.Empty<String>()).
                             SetName("A reply to a message from Alice@example.org goes to Alice@example.org, for one whose own address is alice@example.org").
                             SetProperty("Finding", "E-41");

            yield return new TestCaseData("From: carol@example.org\r\nTo: Alice@example.org, bob@example.org\r\n",
                                          ReplyKind.All, new[] { "alice@example.org" },
                                          new[] { "carol@example.org", "Alice@example.org", "bob@example.org" }, Array.Empty<String>()).
                             SetName("A reply to all goes to Alice@example.org too, for one whose own address is alice@example.org").
                             SetProperty("Finding", "E-41");

            yield return new TestCaseData("From: carol@example.org\r\nTo: smith@EXAMPLE.org, smith@example.org\r\n",
                                          ReplyKind.All, new[] { "me@example.net" },
                                          new[] { "carol@example.org", "smith@EXAMPLE.org" }, Array.Empty<String>()).
                             SetName("A reply to all goes once to a recipient named twice with its domain in another case (a guard for E-41)").
                             SetProperty("Finding", "E-41");

            yield return new TestCaseData("From: carol@example.org\r\nTo: me@example.net, bob@example.org\r\n",
                                          ReplyKind.All, new[] { "me@EXAMPLE.net" },
                                          new[] { "carol@example.org", "bob@example.org" }, Array.Empty<String>()).
                             SetName("A reply to all leaves out one's own address with its domain in another case (a guard for E-41)").
                             SetProperty("Finding", "E-41");

            yield return new TestCaseData("From: me@EXAMPLE.net\r\nTo: bob@example.org\r\n",
                                          ReplyKind.Sender, new[] { "me@example.net" },
                                          new[] { "bob@example.org" }, Array.Empty<String>()).
                             SetName("A reply to one's own message, its domain in another case, goes where the message went (a guard for E-41)").
                             SetProperty("Finding", "E-41");

        }

        [TestCaseSource(nameof(AnswersToMailboxesThatDifferInCase))]
        [Description("RFC 5321 §2.4: \"the local-part of a mailbox MUST BE treated as case sensitive\" - Smith@ and smith@ are two mailboxes, and Alice@ is not alice@; RFC 5322 §3.6.3: \"In the absence of the \"Reply-To:\" field, replies SHOULD by default be sent to the mailbox(es) specified in the \"From:\" field\" - and a reply to all goes to everybody in To and Cc but oneself. Domains are compared without case (RFC 5321 §2.4)")]
        public void An_answer_goes_to_each_mailbox_whose_local_part_differs_in_case(String Header, ReplyKind Kind, String[] Own, String[] To, String[] Cc)
        {

            var addressing = MailReplies.Addressing(Original(Header), Kind, Own);

            Assert.Multiple(() => {
                Assert.That(Addresses(addressing.To), Is.EqualTo(To), "To");
                Assert.That(Addresses(addressing.Cc), Is.EqualTo(Cc), "Cc");
            });

        }

        #endregion

        #region E-45: one mailbox, its domain in U-labels and in A-labels

        private static IEnumerable<TestCaseData> AnswersToMailboxesInEitherForm()
        {

            TestCaseData Case(String Name, String Header, ReplyKind Kind, String Own, params String[] To)
                => new TestCaseData(Header, Kind, Own, To).SetName(Name).
                                                           SetProperty("Finding", "E-45");

            yield return Case("A reply to all leaves out one's own address, its domain in the other form",
                              "From: carol@example.org\r\nTo: me@xn--bcher-kva.test, bob@example.org\r\n",
                              ReplyKind.All, "me@b\u00FCcher.test",
                              "carol@example.org", "bob@example.org");

            yield return Case("A reply to one's own message, its domain in the other form, goes where the message went",
                              "From: me@b\u00FCcher.test\r\nTo: bob@example.org\r\n",
                              ReplyKind.Sender, "me@xn--bcher-kva.test",
                              "bob@example.org");

            yield return Case("A reply to all goes once to a recipient named twice, its domain in both forms",
                              "From: carol@example.org\r\nTo: bob@xn--bcher-kva.test, bob@b\u00FCcher.test\r\n",
                              ReplyKind.All, "me@example.net",
                              "carol@example.org", "bob@xn--bcher-kva.test");

        }

        [TestCaseSource(nameof(AnswersToMailboxesInEitherForm))]
        [Description("RFC 5890 §2.3.2.4: \"In IDNA, equivalence of labels is defined in terms of the A-labels. If the A-labels are equal in a case-independent comparison, then the labels are considered equivalent, no matter how they are represented\" - bob@b\u00FCcher.test and bob@xn--bcher-kva.test are one mailbox. RFC 5322 §3.6.3 has no requirement on who is left out of a reply")]
        public void An_answer_takes_a_domain_in_both_forms_for_one(String Header, ReplyKind Kind, String Own, String[] To)

            => Assert.That(Addresses(MailReplies.Addressing(Original(Header), Kind, [ Own ]).To), Is.EqualTo(To));

        #endregion

    }

}
