const questions = require("../data/questions");

module.exports = (io, socket, rooms) => {

    socket.on("startGame", (roomId) => {
        const room = rooms[roomId];
        if (!room) return;

        const player = room.players.find(p => p.socketId === socket.id);
        if (!player || !player.isHost) return;

        room.questions = [...questions].sort(() => Math.random() - 0.5);
        room.current = 0;
        room.answeredPlayers = {};

        io.to(roomId).emit("gameStarted");

        setTimeout(() => {
            sendQuestion(io, roomId, room);
        }, 2000);
    });

    socket.on("answer", ({ roomId, answer }) => {
        const room = rooms[roomId];
        if (!room) return;

        const player = room.players.find(
            p => p.socketId === socket.id
        );

        if (!player) return;

        if (room.answeredPlayers[player.playerId]) {
            return;
        }

        room.answeredPlayers[player.playerId] = true;

        const q = room.questions[room.current];

        const timeUsed = Math.floor(
            (Date.now() - room.questionStartTime) / 1000
        );

        const timeLeft = Math.max(10 - timeUsed, 1);

        if (answer === q.correct) {
            player.score += timeLeft * 100;
        }

        io.to(roomId).emit("updatePlayers", room.players);
    });

};


function sendQuestion(io, roomId, room) {
    if (room.current >= room.questions.length) {

        const sortedPlayers = room.players.sort((a, b) => b.score - a.score);

        io.to(roomId).emit("gameOver", sortedPlayers);
        return;
    }

    const q = room.questions[room.current];

    room.questionStartTime = Date.now();
    room.answeredPlayers = {};

    io.to(roomId).emit("newQuestion", {
        question: q.question,
        image: q.image,
        options: q.options
    });

    setTimeout(() => {
        endQuestion(io, roomId, room);
    }, 10000);
}


function endQuestion(io, roomId, room) {
    const q = room.questions[room.current];

    if (!q) {
        io.to(roomId).emit("gameOver", room.players);
        return;
    }

    io.to(roomId).emit("showAnswer", {
        correct: q.correct,
        players: room.players
    });

    room.current++;

    if (room.current < room.questions.length) {
        setTimeout(() => {
            sendQuestion(io, roomId, room);
        }, 3000);
    } else {
        io.to(roomId).emit("gameOver", room.players);
    }
}