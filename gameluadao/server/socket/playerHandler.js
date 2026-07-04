module.exports = (io, socket, rooms) => {

    socket.on("joinRoom", ({ name, avatar, roomId, playerId }) => {
        const room = rooms[roomId];
        if (!room) return;

        socket.join(roomId);

        const isHost = playerId === room.hostId;

        const exists = room.players.find(p => p.playerId === playerId);

        if (!exists) {
            room.players.push({
                playerId,
                socketId: socket.id,
                name,
                avatar,
                score: 0,
                isHost
            });
        } else {
            exists.socketId = socket.id;
        }

        io.to(roomId).emit("updatePlayers", room.players);
    });

};