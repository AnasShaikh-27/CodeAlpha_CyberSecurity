const emailsData = {
    phish1: {
        from: "IT Support Desk <span class='spoof-highlight'>admin@corpp-update-sec.com</span>",
        to: "you@company.com",
        date: "Today, 09:14 AM",
        subject: "URGENT: Password Expiration Notice - Action Required",
        body: `
            <p>Dear Employee,</p><br>
            <p>Your corporate Microsoft 365 password is set to expire in <strong style="color: #ef4444;">2 hours</strong>. Failure to update your credentials immediately will result in your email account being suspended and account lockout.</p><br>
            <p>Please click the secure link below to verify your identity and retain your active login session:</p><br>
            <p><a href="#" onclick="alert('⚠️ PHISHING WARNING! In a real attack, clicking this link would steal your credentials!'); return false;" style="background: #ef4444; color: #fff; padding: 10px 16px; border-radius: 6px; text-decoration: none; display: inline-block; font-weight: bold;">Verify & Keep Password Active →</a></p><br>
            <p><em>Link Target: http://corpp-update-sec.com/login/auth-steal.php</em></p><br>
            <p>Regards,<br>Global IT Service Desk</p>
        `,
        redFlags: [
            "<strong>Spoofed Sender Domain:</strong> The email claims to be from IT Support but originates from an external domain <code>@corpp-update-sec.com</code> instead of the internal company domain.",
            "<strong>Artificial Urgency:</strong> Uses high-pressure tactic ('Expires in 2 hours', 'Account lockout') to prevent rational analysis.",
            "<strong>Suspicious Hyperlink:</strong> Destination URL leads to an unencrypted external domain designed to harvest credentials.",
            "<strong>Generic Greeting:</strong> Addressed to 'Dear Employee' rather than your actual name."
        ]
    },
    legit1: {
        from: "HR Department &lt;hr@company.com&gt;",
        to: "you@company.com",
        date: "Yesterday, 04:30 PM",
        subject: "Quarterly All-Hands Meeting Agenda",
        body: `
            <p>Hi Team,</p><br>
            <p>Please join us tomorrow at 10:00 AM EST for our Q3 All-Hands company meeting.</p><br>
            <p>You can find the slides and video conference link on the internal intranet portal. No password updates or urgent verifications are required.</p><br>
            <p>Best regards,<br>Human Resources Team</p>
        `,
        redFlags: [
            "<strong>Legitimate Domain:</strong> Verified sender address matches the official company domain <code>@company.com</code>.",
            "<strong>No Pressure Tactic:</strong> Informative communication without forced immediate actions or credential requests.",
            "<strong>Safe Internal Link:</strong> Directs users to the standard internal intranet portal."
        ]
    },
    phish2: {
        from: "Payroll Services <span class='spoof-highlight'>payroll-notification@payro11-portal.net</span>",
        to: "you@company.com",
        date: "Today, 11:02 AM",
        subject: "Direct Deposit Failure - Update Payment Info",
        body: `
            <p>ATTENTION,</p><br>
            <p>Your recent monthly salary payment of $4,250.00 failed to process due to incorrect routing details on file.</p><br>
            <p>To avoid delay in receiving your paycheck, submit your bank credentials and SSN via the secure payroll portal update form:</p><br>
            <p><a href="#" onclick="alert('⚠️ PHISHING WARNING! Never enter bank info via unverified email links!'); return false;" style="color: #06b6d4; text-decoration: underline; font-weight: bold;">http://payro11-portal.net/update-banking-info</a></p><br>
            <p>Thank you,<br>Payroll Department</p>
        `,
        redFlags: [
            "<strong>Typosquatted Domain:</strong> Notice the number <code>11</code> substituting letters in <code>payro11-portal.net</code>.",
            "<strong>Financial & Sensitive Info Request:</strong> Demands immediate entry of sensitive banking info and SSN via an external web link.",
            "<strong>Financial Scare Tactic:</strong> Threatens withholding salary payment to force quick compliance."
        ]
    }
};

const quizQuestions = [
    {
        question: "Which of the following is the single biggest indicator that an email is a phishing attempt?",
        options: [
            "The email contains images and formatted text.",
            "The sender address domain doesn't match the actual company/organization domain.",
            "The email was received outside of regular business hours.",
            "The email asks you to attend a meeting next week."
        ],
        correct: 1,
        explanation: "Domain mismatch (e.g. support@paypa1-security.com vs paypal.com) is the primary sign of an impersonation/phishing attack."
    },
    {
        question: "You receive an urgent email from your CEO requesting an immediate gift card purchase. What should you do?",
        options: [
            "Buy the gift cards immediately to avoid disappointing the CEO.",
            "Reply directly to the email asking if it is really the CEO.",
            "Verify the request through an out-of-band secondary channel (e.g. phone call or Slack message).",
            "Forward the email to all employees."
        ],
        correct: 2,
        explanation: "CEO Fraud / Business Email Compromise (BEC) attacks often spoof high-level executives. Always verify through a second communication channel."
    },
    {
        question: "What should you do before clicking on any hyperlink in an unexpected email?",
        options: [
            "Double-click it quickly.",
            "Hover your mouse over the link to verify the underlying destination URL.",
            "Disable your antivirus software.",
            "Copy and paste it into social media."
        ],
        correct: 1,
        explanation: "Hovering exposes the true URL endpoint, revealing hidden redirects or deceptive phishing pages."
    },
    {
        question: "What is Multi-Factor Authentication (MFA) and why is it essential?",
        options: [
            "A system that sends email spam.",
            "A security control requiring two or more credentials (e.g., password + authenticator code) before granting access.",
            "A software that makes your computer faster.",
            "An online store for security tools."
        ],
        correct: 1,
        explanation: "MFA blocks unauthorized account access even if an attacker successfully steals a user's password via phishing."
    }
];

let currentQuizIndex = 0;
let score = 0;

document.addEventListener("DOMContentLoaded", () => {
    initTabs();
    initSimulator();
    initQuiz();
});

// Tab Navigation
function initTabs() {
    const tabBtns = document.querySelectorAll(".tab-btn");
    tabBtns.forEach(btn => {
        btn.addEventListener("click", () => {
            tabBtns.forEach(b => b.classList.remove("active"));
            document.querySelectorAll(".tab-pane").forEach(p => p.classList.remove("active"));

            btn.classList.add("active");
            const tabId = btn.getAttribute("data-tab");
            document.getElementById(tabId).classList.add("active");
        });
    });
}

// Simulator Initialization
function initSimulator() {
    const emailCards = document.querySelectorAll(".email-card");
    emailCards.forEach(card => {
        card.addEventListener("click", () => {
            emailCards.forEach(c => c.classList.remove("active"));
            card.classList.add("active");

            const key = card.getAttribute("data-email");
            renderEmail(key);
        });
    });

    // Render default email
    renderEmail("phish1");
}

function renderEmail(key) {
    const data = emailsData[key];
    if (!data) return;

    document.getElementById("view-from").innerHTML = data.from;
    document.getElementById("view-to").textContent = data.to;
    document.getElementById("view-date").textContent = data.date;
    document.getElementById("view-subject").textContent = data.subject;
    document.getElementById("view-body").innerHTML = data.body;

    const flagsList = document.getElementById("view-redflags");
    flagsList.innerHTML = "";
    data.redFlags.forEach(flag => {
        const li = document.createElement("li");
        li.innerHTML = flag;
        flagsList.appendChild(li);
    });
}

// Quiz Initialization
function initQuiz() {
    currentQuizIndex = 0;
    score = 0;
    renderQuestion();

    document.getElementById("next-btn").addEventListener("click", () => {
        currentQuizIndex++;
        if (currentQuizIndex < quizQuestions.length) {
            renderQuestion();
        } else {
            showQuizResults();
        }
    });

    document.getElementById("restart-quiz-btn").addEventListener("click", () => {
        document.getElementById("quiz-results").classList.add("hidden");
        document.getElementById("quiz-box").classList.remove("hidden");
        currentQuizIndex = 0;
        score = 0;
        renderQuestion();
    });
}

function renderQuestion() {
    const q = quizQuestions[currentQuizIndex];
    document.getElementById("quiz-progress-text").textContent = `Question ${currentQuizIndex + 1} of ${quizQuestions.length}`;
    document.getElementById("progress-fill").style.width = `${((currentQuizIndex + 1) / quizQuestions.length) * 100}%`;

    document.getElementById("quiz-question").textContent = q.question;
    
    const optionsGrid = document.getElementById("quiz-options");
    optionsGrid.innerHTML = "";

    const feedback = document.getElementById("quiz-feedback");
    feedback.className = "quiz-feedback hidden";
    document.getElementById("next-btn").classList.add("hidden");

    q.options.forEach((optText, idx) => {
        const btn = document.createElement("button");
        btn.className = "option-btn";
        btn.textContent = `${String.fromCharCode(65 + idx)}) ${optText}`;
        btn.addEventListener("click", () => handleAnswer(idx, btn));
        optionsGrid.appendChild(btn);
    });
}

function handleAnswer(selectedIdx, selectedBtn) {
    const q = quizQuestions[currentQuizIndex];
    const optionBtns = document.querySelectorAll(".option-btn");
    
    optionBtns.forEach(btn => btn.disabled = true);

    const feedback = document.getElementById("quiz-feedback");

    if (selectedIdx === q.correct) {
        score++;
        selectedBtn.classList.add("correct");
        feedback.className = "quiz-feedback success";
        feedback.innerHTML = `<strong>Correct!</strong> ${q.explanation}`;
    } else {
        selectedBtn.classList.add("wrong");
        optionBtns[q.correct].classList.add("correct");
        feedback.className = "quiz-feedback error";
        feedback.innerHTML = `<strong>Incorrect.</strong> ${q.explanation}`;
    }

    feedback.classList.remove("hidden");
    document.getElementById("next-btn").classList.remove("hidden");
}

function showQuizResults() {
    document.getElementById("quiz-box").classList.add("hidden");
    const resultsBox = document.getElementById("quiz-results");
    resultsBox.classList.remove("hidden");

    const percentage = Math.round((score / quizQuestions.length) * 100);
    const scoreBadge = document.getElementById("score-badge");
    scoreBadge.textContent = `${percentage}%`;

    const summary = document.getElementById("score-summary");
    if (percentage === 100) {
        scoreBadge.style.color = "#10b981";
        summary.textContent = "Outstanding! You scored 100% and demonstrated expert phishing identification skills.";
    } else if (percentage >= 75) {
        scoreBadge.style.color = "#3b82f6";
        summary.textContent = "Great job! You passed the phishing awareness assessment. Review the guide for 100% perfection.";
    } else {
        scoreBadge.style.color = "#ef4444";
        summary.textContent = "Keep learning! Please review the Phishing Defense Guide to strengthen your detection skills.";
    }
}