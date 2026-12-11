/* Shared password strength indicator.
   Used on Register, Profile > Change Password, and Admin > Reset Password.

   Expects the following markup (any may be omitted from a given page):
     #passwordStrengthContainer  - wrapper, shown/hidden based on input
     #passwordStrengthBarInner   - strength bar fill
     #passwordStrengthLabel      - text label (e.g. "Strong")
     #passwordRequirements       - <ul> with <li data-requirement="..."> items
*/

const PASSWORD_STRENGTH_LABELS = ["Very Weak", "Weak", "Fair", "Good", "Strong", "Very Strong"];
const PASSWORD_STRENGTH_COLORS = ["#dc2626", "#f97316", "#eab308", "#84cc16", "#059669", "#059694"];

const PASSWORD_REQUIREMENTS = [
    { key: "length",  test: (p) => p.length >= 8 },
    { key: "upper",   test: (p) => /[A-Z]/.test(p) },
    { key: "number",  test: (p) => /\d/.test(p) },
    { key: "special", test: (p) => /[^A-Za-z0-9]/.test(p) },
];

function calculatePasswordStrength(password) {
    let score = 0;
    if (password.length >= 8) score++;
    if (/[A-Z]/.test(password)) score++;
    if (/[a-z]/.test(password)) score++;
    if (/\d/.test(password)) score++;
    if (/[^A-Za-z0-9]/.test(password)) score++;
    return score;
}

function updatePasswordStrengthUI(password) {
    const container = document.getElementById("passwordStrengthContainer");
    const bar = document.getElementById("passwordStrengthBarInner");
    const label = document.getElementById("passwordStrengthLabel");
    const requirements = document.getElementById("passwordRequirements");

    if (container) {
        container.style.display = password ? "block" : "none";
    }

    if (password) {
        const score = calculatePasswordStrength(password);
        if (bar) {
            bar.style.width = (score / 5) * 100 + "%";
            bar.style.backgroundColor = PASSWORD_STRENGTH_COLORS[score] || PASSWORD_STRENGTH_COLORS[0];
        }
        if (label) {
            label.textContent = PASSWORD_STRENGTH_LABELS[score] || PASSWORD_STRENGTH_LABELS[0];
            label.style.color = PASSWORD_STRENGTH_COLORS[score] || PASSWORD_STRENGTH_COLORS[0];
        }
    } else {
        if (bar) bar.style.width = "0%";
        if (label) label.textContent = "";
    }

    if (requirements) {
        PASSWORD_REQUIREMENTS.forEach((req) => {
            const item = requirements.querySelector(`[data-requirement="${req.key}"]`);
            if (item) item.classList.toggle("met", req.test(password));
        });
    }
}
