export function renderPlayers(players) {
    const ul = document.getElementById("players");
    if (!ul) return;

    ul.innerHTML = "";

    players.forEach(p => {
        const li = document.createElement("li");
        li.innerText = p.name;
        ul.appendChild(li);
    });
}