const generatePin = require("../utils/generatePin");

module.exports = (io, socket, rooms) => {

    socket.on("createRoom", ({ name, avatar, playerId }) => {
        const roomId = generatePin();

        rooms[roomId] = {
            hostId: playerId,
            players: [],
            questionIndex: 0,
            questions: []
        };

        socket.join(roomId);

        socket.emit("roomCreated", { roomId });
    });

};