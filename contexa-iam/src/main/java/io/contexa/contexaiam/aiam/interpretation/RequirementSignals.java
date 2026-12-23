/*
 * Copyright 2026 The Contexa Project
 *
 * The Contexa Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.contexa.contexaiam.aiam.interpretation;

import java.util.regex.Pattern;

/**
 * Words that show what a request asks for, whatever the model made of it. A signal the reading of the model leaves out
 * is asked about, so that a condition the request has is never lost without a word.
 */
enum RequirementSignals {

    EXTRA_AUTHENTICATION(false, "(?:추가|2차|이중|이단계|다단계|재)\\s*인증|본인\\s*(?:확인|인증)|\\b(?:mfa|otp|2fa|passkeys?)\\b|패스키"
            + "|\\b(?:two|multi)[- ]factor\\b|\\bstep[- ]up\\b|\\bre-?authenticat\\w*"),
    APPROVAL(false, "(?:승인|결재|허락|동의|검토)\\s*(?:을|를)?\\s*(?:받|얻|거친|거쳐|후|뒤|없이)|(?:승인|결재|검토)된"
            + "|\\bapprov(?:al|als|ed)\\b|\\bconsent\\b"),
    COUNT(false, "(?:\\d+|(?<![가-힣])(?:한|두|세|네|다섯|여섯|일곱|여덟|아홉|열|몇))\\s*(?:번|회|차례|건|명|개(?!월)|대(?!역))"
            + "|하루에|하루\\s*(?:한도|최대)|(?:시간|분|초)당|일일|한\\s*달에|일주일에|횟수|한도|\\b(?:once|twice|(?:\\d+|three|four|five|ten) times"
            + "|per (?:day|hour|minute|week|month)|(?:a|each) (?:day|week|month)|rate limit|quota)\\b"),
    DAY(false, "(?<![가-힣])[월화수목금토일]\\s*요일|평일|주말|주중|휴일|공휴일|요일|명절"
            + "|\\b(?:(?:mon|tues|wednes|thurs|fri|satur|sun)days?|weekdays?|weekends?|holidays?)\\b"),
    PERIOD(false, "\\d+\\s*(?:년|개월|달(?!러)|주(?!소)|일)(?!\\s*요일)|\\d{1,2}\\s*월(?!\\s*요일)|\\d+\\s*(?:시간|분|초)\\s*(?:동안|이내|내|안|마다)"
            + "|(?:이번|다음|지난)\\s*(?:주|달|해)|오늘|내일|어제|올해|내년|작년|임시로|당분간|\\d{4}[-./]\\d{1,2}"
            + "|\\b(?:today|tomorrow|yesterday|(?:this|next|last) (?:week|month|year)|temporar\\w+"
            + "|january|february|march|april|june|july|august|september|october|november|december)\\b"),
    PLACE(false, "지점|지사|본사|매장|공장|창고|지역|국내|해외|국외|국가|나라"
            + "|\\b(?:branch(?:es)?|countr(?:y|ies)|regions?|abroad|overseas|headquarters|domestic|foreign)\\b"),
    DEVICE(false, "모바일|휴대\\s*폰|핸드폰|스마트폰|태블릿|노트북|(?<![가-힣])앱|기기|단말|(?<![A-Za-z])PC(?![A-Za-z])|브라우저"
            + "|\\b(?:mobile|phones?|devices?|apps?|laptops?|browsers?|tablets?|desktops?|vpn)\\b"),
    HOURS(true, "\\d{1,2}\\s*시(?!간)|\\d{1,2}\\s*:\\s*\\d{2}|오전|오후|새벽|아침|점심|저녁|심야|야간|정오|자정|(?<![가-힣])[밤낮](?=\\s|에|$)"
            + "|(?:업무|근무|영업|일과)\\s*시간|시간대|시간에|퇴근|출근|\\b\\d{1,2}\\s*[ap]\\.?m\\b"
            + "|\\b(?:noon|midnight|nights?|evenings?|mornings?|afternoons?|hours|lunch|overnight)\\b"),
    NETWORK(true, "\\d{1,3}(?:\\.\\d{1,3}){3}|네트워크|사내|사외|회사|외부|내부|사무실|오피스|아이피|대역|재택|원격|(?<![A-Za-z])IP(?![A-Za-z])"
            + "|\\b(?:networks?|intranet|on-?site|off-?site|outside|inside|offices?|remote(?:ly)?)\\b"),
    AMOUNT(true, "[\\d십백천만억]\\s*(?:원|달러)|금액|[$₩]\\s*\\d|이상|이하|미만|초과|넘는|넘은|넘지|\\b(?:won|dollars?|usd|krw|amounts?"
            + "|more than|less than|at (?:least|most)|over|under|above|below|exceed\\w*)\\b"),
    OWNER(true, "본인|자기|자신|스스로|(?<![가-힣])(?:내|나의|제|내가|제가)(?=\\s)|작성자|등록자|소유|주인|담당"
            + "|\\b(?:own|owners?|owned|their|his|her|my|mine|themselves|creators?|authors?)\\b"),
    VERDICT(true, "보안\\s*(?:판정|판단|평가|심사|검사)|판정|위험|의심|(?<![A-Za-z])AI(?![A-Za-z])|인공지능"
            + "|\\b(?:verdicts?|risk\\w*|security (?:judg\\w*|decision|check|analysis)|suspicious)\\b"),
    EXCEPTION(true, "말고|빼고|제외|이외|(?<!해)외에|(?<!해)외의|밖에|아니|아닌|않은|않는|없는|없이"
            + "|\\b(?:unless|except\\w*|excluding|other than|besides|without|not|but)\\b"),
    CONDITION(true, "경우|(?<![가-힣])때|만약|(?:이|하|으|되|오|가)면|라면|다면|조건|아야|어야|해야|(?<!제)한해|이후|이전|전에|후에|뒤에|동안|까지|부터|중에|다만|(?<![가-힣])단,"
            + "|\\b(?:if|when|whenever|while|until|till|after|before|since|provided|as long as|once|during|between)\\b"),
    NUMBER(true, "\\d+");

    /** Words that say people are stopped. They are looked for first: "못 보게 해줘" also holds the ending of an allowance. */
    static final Pattern FORBIDS = Pattern.compile("(?:하지|지)\\s*못\\s*하?[가-힣]*|(?<![가-힣])못\\s*(?:하|[가-힣]{1,5}\\s*(?:게|도록|하))[가-힣]*"
            + "|지\\s*(?:않(?!은|는|고)|말)[가-힣]*|수\\s*없(?!는)[가-힣]*|(?<![가-힣])안\\s*(?:되|돼|된|[가-힣]{1,5}(?:게|도록))[가-힣]*"
            + "|(?<![가-힣])막(?:아|고|자|기|음|는|았|혀|히|힌|게|도록)[가-힣]*"
            + "|차단[가-힣]*|금지[가-힣]*|거부[가-힣]*|거절[가-힣]*|불가[가-힣]*"
            + "|\\b(?:do not|don't|never|must not|mustn't|may not|should not|shouldn't|cannot|can't|can not)(?:\\s+(?:be\\s+)?(?:allow|let|permit|able)\\w*)?"
            + "|\\b(?:not (?:be )?(?:allowed|able|permitted)|block\\w*|den(?:y|ied|ies)|prevent\\w*|forbid\\w*|forbidden|prohibit\\w*|disallow\\w*|ban(?:s|ned|ning)?"
            + "|stop\\w*|refuse\\w*|reject\\w*|nobody|no one|none)\\b", Pattern.CASE_INSENSITIVE);
    /** "막지 말고", "do not block": the words of stopping, taken back. */
    static final Pattern FORBIDS_TAKEN_BACK = Pattern.compile("(?:막|차단하|금지하|거부하|제한하)지\\s*(?:않|안|말|마)"
            + "|\\b(?:do not|don't|never|not|stop) (?:block|deny|prevent|forbid|prohibit|stop)\\w*", Pattern.CASE_INSENSITIVE);
    static final Pattern PERMITS = Pattern.compile("수\\s*있[가-힣]*|허용[가-힣]*|허락[가-힣]*|가능[가-힣]*|열어[가-힣]*|통과[가-힣]*"
            + "|[가-힣]+(?:게|도록)(?:만)?\\s*(?:해|하|허|좀)[가-힣]*|되(?:게|도록|고|며|지만)|돼"
            + "|\\b(?:may|can|allow\\w*|permit\\w*|let|lets|grants?|granted|able to|open)\\b", Pattern.CASE_INSENSITIVE);
    /** "Nobody may" stops people: its "may" allows nothing. */
    static final Pattern NOBODY = Pattern.compile("\\b(?:nobody|no one|none)\\b", Pattern.CASE_INSENSITIVE);
    static final Pattern KEPT_TO_SOME = Pattern.compile("[가-힣)A-Za-z]만(?![가-힣]|\\s*(?:원|달러|유로|엔))|\\bonly\\b", Pattern.CASE_INSENSITIVE);

    static final Pattern PATH = Pattern.compile("(?<![\\w.])/[\\w*{}/.$-]*(?<![.])|(?<![A-Za-z])(?:GET|POST|PUT|PATCH|DELETE)(?![A-Za-z])");

    private final boolean askable;
    private final Pattern pattern;

    RequirementSignals(boolean askable, String pattern) {
        this.askable = askable;
        this.pattern = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);
    }

    Pattern pattern() {
        return pattern;
    }

    /** Whether a policy can be made of it when its words are clear. The others no policy can check. */
    boolean askable() {
        return askable;
    }

    boolean in(String words) {
        return pattern.matcher(words).find();
    }

    /** The first thing in the words that no policy can check; null when there is none. */
    static RequirementSignals unsupported(String words) {
        for (RequirementSignals signal : values()) {
            if (!signal.askable && signal.in(words)) {
                return signal;
            }
        }
        return null;
    }
}
