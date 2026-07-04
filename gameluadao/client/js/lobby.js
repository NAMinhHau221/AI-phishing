const socket = io();

const roomId = localStorage.getItem("roomId");
const name = localStorage.getItem("name");
const avatar = localStorage.getItem("avatar");

const roomEl = document.getElementById("roomId");
if (roomEl) {
    roomEl.innerText = "PIN: " + roomId;
}
const playerId = localStorage.getItem("playerId");

window.startGame = function() {
    socket.emit("startGame", roomId);
};

socket.on("connect", () => {
    socket.emit("joinRoom", {
        name: localStorage.getItem("name"),
        avatar: localStorage.getItem("avatar"),
        roomId,
        playerId
    });
});


socket.on("updatePlayers", (players) => {
            const container = document.getElementById("players");
            if (!container) return;

            container.innerHTML = "";

            let isHost = false;

            players.forEach(player => {

                        const card = document.createElement("div");
                        card.className = "player-card";

                        card.innerHTML = `
            <img src="./assets/avatar/${player.avatar || '1.png'}">
            <h3>${player.name}</h3>
            ${
                player.isHost
                ? `<div class="host-badge">👑 Host</div>`
                : `<div>Player</div>`
            }
        `;

        if (player.playerId === playerId && player.isHost) {
            isHost = true;
        }

        container.appendChild(card);
    });

    const btn = document.getElementById("startBtn");

    if (btn) {
        btn.style.display = isHost ? "inline-block" : "none";
    }
});

socket.on("gameStarted", () => {
    window.location.href = "game.html";
});