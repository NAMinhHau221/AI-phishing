const socket = io();
const profileBtn = document.querySelector(".profile");
const modal = document.getElementById("profileModal");
const closeBtn = document.getElementById("closeProfile");
const saveBtn = document.getElementById("saveProfile");

profileBtn.addEventListener("click", () => {
    modal.classList.remove("hidden");

    document.getElementById("playerNameInput").value =
        localStorage.getItem("name") || "";

    document.getElementById("currentAvatar").src =
        "assets/avatar/" +
        (localStorage.getItem("avatar") || "1.png");
});
const avatarSelect = document.getElementById("avatarSelect");

avatarSelect.addEventListener("change", () => {
    document.getElementById("currentAvatar").src =
        "assets/avatar/" + avatarSelect.value;
});

closeBtn.addEventListener("click", () => {
    modal.classList.add("hidden");
});

saveBtn.addEventListener("click", () => {
    const name = document.getElementById("playerNameInput").value;
    const avatar = document.getElementById("avatarSelect").value;

    localStorage.setItem("name", name);
    localStorage.setItem("avatar", avatar);

    alert("Lưu profile thành công!");
    modal.classList.add("hidden");
});

function getName() {
    let name = localStorage.getItem("name");

    if (!name) {
        name = prompt("Nhập tên của bạn:");
        if (!name) return null;

        localStorage.setItem("name", name);
    }

    return name;
}

function getPlayerId() {
    let id = localStorage.getItem("playerId");

    if (!id) {
        id = crypto.randomUUID();
        localStorage.setItem("playerId", id);
    }

    return id;
}

function createGame() {
    const name = getName();
    if (!name) return;

    const avatar = localStorage.getItem("avatar") || "1.png";
    const playerId = getPlayerId();

    socket.emit("createRoom", {
        name: localStorage.getItem("name"),
        avatar: localStorage.getItem("avatar"),
        playerId
    });

    socket.on("roomCreated", ({ roomId }) => {
        localStorage.setItem("roomId", roomId);
        localStorage.setItem("avatar", avatar);
        localStorage.setItem("name", name);
        localStorage.setItem("playerId", playerId);

        window.location.href = "lobby.html";
    });
}

function joinGame() {
    const name = getName();
    if (!name) return;

    const roomId = document.getElementById("roomInput").value.trim();
    if (!roomId) {
        alert("Nhập PIN!");
        return;
    }

    const avatar = localStorage.getItem("avatar") || "1.png";
    const playerId = getPlayerId();

    localStorage.setItem("roomId", roomId);
    localStorage.setItem("avatar", avatar);
    localStorage.setItem("name", name);
    localStorage.setItem("playerId", playerId);

    window.location.href = "lobby.html";
}