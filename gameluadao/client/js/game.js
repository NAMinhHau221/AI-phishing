const socket = io();
const roomId = localStorage.getItem("roomId");

socket.emit("joinRoom", {
    name: localStorage.getItem("name"),
    avatar: localStorage.getItem("avatar"),
    roomId,
    playerId: localStorage.getItem("playerId")
});

let timerInterval;

socket.on("newQuestion", (q) => {
    localStorage.removeItem("myAnswer");
    document.getElementById("question").innerText = q.question;
    document.getElementById("img").src = q.image;

    const answers = document.getElementById("answers");
    answers.innerHTML = "";

    const colors = ["red", "blue", "yellow", "green"];

    q.options.forEach((opt, index) => {
        const btn = document.createElement("button");
        btn.innerText = opt;
        btn.className = `answer-btn ${colors[index]}`;

        btn.onclick = () => {

            const allBtns = document.querySelectorAll(".answer-btn");

            allBtns.forEach(b => {
                b.disabled = true;
                b.style.opacity = "0.5";
            });

            btn.style.opacity = "1";
            btn.style.border = "4px solid white";

            localStorage.setItem("myAnswer", index);

            socket.emit("answer", {
                roomId,
                answer: index
            });
        };

        answers.appendChild(btn);
    });

    startTimer(10);
});

function startTimer(seconds) {
    clearInterval(timerInterval);

    let time = seconds;
    const fill = document.getElementById("timerFill");

    fill.style.width = "100%";

    timerInterval = setInterval(() => {
        time--;

        document.getElementById("timerText").innerText = time + "s";
        fill.style.width = (time / seconds) * 100 + "%";

        if (time <= 0) {
            clearInterval(timerInterval);
        }
    }, 1000)
}
socket.on("showAnswer", ({ correct, players }) => {

    document.getElementById("question").innerText =
        correct === 0 ? "✅ Đáp án: An toàn" : "🚨 Đáp án: Lừa đảo";

    showLeaderboard(players);
});

function showLeaderboard(players) {
    const modal = document.getElementById("leaderboardModal");
    const content = document.getElementById("leaderboardContent");

    players.sort((a, b) => b.score - a.score);

    content.innerHTML = "";

    players.forEach((p, index) => {
        content.innerHTML += `
            <div class="${index===0 ? 'winner':''}">
                ${index===0 ? "👑 " : ""}
                ${p.name}: ${p.score}
            </div>
        `;
    });

    modal.style.display = "block";

    setTimeout(() => {
        modal.style.display = "none";
    }, 3000);
}

socket.on("gameOver", (players) => {
    document.getElementById("leaderboardModal").style.display = "none";
    clearInterval(timerInterval);

    players.sort((a, b) => b.score - a.score);

    // Ẩn ảnh
    document.getElementById("img").style.display = "none";

    // Ẩn timer
    document.getElementById("timerBar").style.display = "none";
    document.getElementById("timerText").style.display = "none";

    // đổi tiêu đề
    document.getElementById("question").innerHTML =
        "🏆 FINAL LEADERBOARD";

    // xóa đáp án cũ
    const answers = document.getElementById("answers");
    answers.innerHTML = "";

    players.forEach((p, index) => {
        const div = document.createElement("div");

        div.style.background = "white";
        div.style.color = "black";
        div.style.padding = "20px";
        div.style.margin = "15px";
        div.style.borderRadius = "15px";
        div.style.fontSize = "24px";
        div.style.fontWeight = "bold";

        div.innerHTML = `
            ${index === 0 ? "👑 " : ""}
            #${index + 1} - ${p.name}: ${p.score} điểm
        `;

        answers.appendChild(div);
    });
});