const players = JSON.parse(localStorage.getItem("result"));
const ul = document.getElementById("result");

players.sort((a, b) => b.score - a.score);

players.forEach(p => {
    const li = document.createElement("li");
    li.innerText = `${p.name} - ${p.score}`;
    ul.appendChild(li);
});